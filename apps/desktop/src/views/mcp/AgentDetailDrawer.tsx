import { useEffect, useRef, useState } from "react";
import { AlertTriangle, FolderOpen, Trash2 } from "lucide-react";
import { InspectorDrawer } from "../../components/ui/InspectorDrawer";
import { MacToggle } from "../../components/ui/MacToggle";
import type { AgentUninstallPlan, DetectedAgent } from "../../types";
import { fmtBytes } from "../../utils";
import { AGENT_CAT_LABELS } from "./types";

interface Props {
  activeAgent: DetectedAgent | null;
  onClose: () => void;
  onOpenPath: (path: string) => void;
  onLoadAgentUninstallPlan: (agent: DetectedAgent) => Promise<AgentUninstallPlan | null>;
  onUninstallAgent: (
    agent: DetectedAgent,
    removeConfig: boolean,
    dryRun: boolean
  ) => Promise<boolean>;
}

export function AgentDetailDrawer({
  activeAgent,
  onClose,
  onOpenPath,
  onLoadAgentUninstallPlan,
  onUninstallAgent,
}: Props) {
  const [confirmDrawerUninstall, setConfirmDrawerUninstall] = useState(false);
  const [removeAgentConfig, setRemoveAgentConfig] = useState(false);
  const [agentPlan, setAgentPlan] = useState<AgentUninstallPlan | null>(null);
  const [loadingPlan, setLoadingPlan] = useState(false);
  const [uninstalling, setUninstalling] = useState(false);

  const activeAgentId = activeAgent?.id ?? null;
  const activeAgentRef = useRef<DetectedAgent | null>(activeAgent);
  activeAgentRef.current = activeAgent;

  useEffect(() => {
    setConfirmDrawerUninstall(false);
    setRemoveAgentConfig(false);
  }, [activeAgentId]);

  useEffect(() => {
    const target = activeAgentRef.current;
    if (!activeAgentId || !target) {
      setAgentPlan(null);
      setLoadingPlan(false);
      return;
    }
    let cancelled = false;
    setLoadingPlan(true);
    setAgentPlan(null);
    onLoadAgentUninstallPlan(target)
      .then((plan) => {
        if (!cancelled) setAgentPlan(plan);
      })
      .finally(() => {
        if (!cancelled) setLoadingPlan(false);
      });
    return () => {
      cancelled = true;
    };
  }, [activeAgentId, onLoadAgentUninstallPlan]);

  if (!activeAgent) return null;

  const agentCanExecute = Boolean(
    agentPlan &&
      !agentPlan.protected &&
      !agentPlan.running &&
      (agentPlan.program_items.length > 0 ||
        (removeAgentConfig && agentPlan.config_items.length > 0))
  );

  const agentPlannedBytes = agentPlan
    ? agentPlan.total_program_bytes + (removeAgentConfig ? agentPlan.total_config_bytes : 0)
    : 0;

  return (
    <InspectorDrawer title={`Agent 管理 · ${activeAgent.name}`} onClose={onClose}>
      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
        <span className={`tag ${activeAgent.running ? "emerald" : "muted"}`}>
          {activeAgent.running ? "运行中" : "未运行"}
        </span>
        <span className="tag accent">
          {AGENT_CAT_LABELS[activeAgent.category] ?? activeAgent.category}
        </span>
        {activeAgent.hook_installed && <span className="tag emerald">护栏已布防</span>}
      </div>

      <div className="secondary" style={{ fontSize: 12, lineHeight: 1.5 }}>
        {activeAgent.summary}
      </div>

      {activeAgent.app_or_bin_path && (
        <div className="kv-block">
          <span className="kv-label">程序 / CLI 路径</span>
          <div className="kv-code">{activeAgent.app_or_bin_path}</div>
        </div>
      )}

      {activeAgent.config_dir && (
        <div className="kv-block">
          <span className="kv-label">配置目录</span>
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <div className="kv-code" style={{ flex: 1, minWidth: 0 }}>
              {activeAgent.config_dir}
            </div>
            <button
              className="btn sm"
              style={{ flexShrink: 0 }}
              onClick={() => onOpenPath(activeAgent.config_dir!)}
            >
              <FolderOpen size={12} /> 打开
            </button>
          </div>
        </div>
      )}

      <div style={{ borderTop: "1px solid var(--hairline)", paddingTop: 12, display: "flex", flexDirection: "column", gap: 10 }}>
        <div style={{ fontWeight: 600, fontSize: 12.5, display: "flex", alignItems: "center", gap: 6 }}>
          <Trash2 size={13} style={{ color: "var(--coral)" }} />
          <span>卸载计划</span>
        </div>

        {loadingPlan ? (
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <div className="skeleton" style={{ height: 42 }} />
            <div className="skeleton" style={{ height: 34 }} />
          </div>
        ) : !agentPlan ? (
          <div className="muted" style={{ fontSize: 12 }}>
            暂未能读取卸载计划
          </div>
        ) : (
          <>
            {agentPlan.warnings.map((w, idx) => (
              <div
                key={idx}
                className="kv-code"
                style={{
                  fontFamily: "var(--font-sans)",
                  borderColor: agentPlan.protected || agentPlan.running ? "var(--coral-border)" : "var(--amber-border)",
                  background: agentPlan.protected || agentPlan.running ? "var(--coral-soft)" : "var(--amber-soft)",
                  color: agentPlan.protected || agentPlan.running ? "var(--coral)" : "var(--amber)",
                  display: "flex",
                  alignItems: "flex-start",
                  gap: 7,
                }}
              >
                <AlertTriangle size={13} style={{ flexShrink: 0, marginTop: 2 }} />
                <span>{w}</span>
              </div>
            ))}

            {!agentPlan.protected && (
              <>
                <div className="kv-block">
                  <span className="kv-label">
                    程序本体 · {agentPlan.program_items.length} 项 · {fmtBytes(agentPlan.total_program_bytes)}
                  </span>
                  {agentPlan.program_items.length === 0 ? (
                    <div className="muted" style={{ fontSize: 12 }}>
                      未检测到独立 .app 或 CLI 可执行程序
                    </div>
                  ) : (
                    <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                      {agentPlan.program_items.map((item, idx) => (
                        <div key={idx} className="kv-code" style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                          <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                            <strong style={{ fontFamily: "var(--font-sans)" }}>{item.label}</strong>
                            {item.size_bytes > 0 && (
                              <span className="muted" style={{ flexShrink: 0 }}>
                                {fmtBytes(item.size_bytes)}
                              </span>
                            )}
                          </div>
                          <div className="muted" style={{ fontSize: 10.5 }}>
                            {item.command_preview ?? item.path}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {agentPlan.config_items.length > 0 && (
                  <div className="kv-block">
                    <label
                      style={{
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 8,
                        cursor: "pointer",
                        padding: "6px 8px",
                        borderRadius: 7,
                        background: "var(--bg-well)",
                        border: "1px solid var(--border-subtle)",
                      }}
                    >
                      <div>
                        <div style={{ fontSize: 12, fontWeight: 500 }}>同时清理配置与记忆目录</div>
                        <div className="muted" style={{ fontSize: 11 }}>
                          {agentPlan.config_items.length} 项 · {fmtBytes(agentPlan.total_config_bytes)}
                        </div>
                      </div>
                      <MacToggle checked={removeAgentConfig} onChange={setRemoveAgentConfig} />
                    </label>

                    {removeAgentConfig && (
                      <div style={{ display: "flex", flexDirection: "column", gap: 5, marginTop: 4 }}>
                        {agentPlan.config_items.map((item, idx) => (
                          <div
                            key={idx}
                            className="kv-code"
                            style={{
                              borderColor: "var(--amber-border)",
                              display: "flex",
                              justifyContent: "space-between",
                              gap: 8,
                            }}
                          >
                            <span className="truncate">{item.label}</span>
                            <span className="muted" style={{ flexShrink: 0 }}>
                              {fmtBytes(item.size_bytes)}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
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
                      确认卸载「{activeAgent.name}」？
                      {removeAgentConfig ? "将同时移除配置与记忆目录。" : "将保留配置目录。"}
                    </div>
                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                      <button
                        className="btn danger sm"
                        disabled={uninstalling}
                        onClick={async () => {
                          const targetId = activeAgent.id;
                          setUninstalling(true);
                          try {
                            const ok = await onUninstallAgent(activeAgent, removeAgentConfig, false);
                            if (ok && activeAgentRef.current?.id === targetId) {
                              setConfirmDrawerUninstall(false);
                              onClose();
                            }
                          } finally {
                            setUninstalling(false);
                          }
                        }}
                      >
                        {uninstalling ? "卸载中..." : "确认卸载"}
                      </button>
                      <button
                        className="btn ghost sm"
                        onClick={() => setConfirmDrawerUninstall(false)}
                      >
                        取消
                      </button>
                    </div>
                  </div>
                )}

                <div style={{ display: "flex", gap: 6, flexWrap: "wrap", paddingTop: 2 }}>
                  <button
                    className="btn sm"
                    disabled={
                      uninstalling ||
                      (agentPlan.program_items.length === 0 &&
                        (!removeAgentConfig || agentPlan.config_items.length === 0))
                    }
                    onClick={() => onUninstallAgent(activeAgent, removeAgentConfig, true)}
                  >
                    演练预览
                  </button>
                  <button
                    className="btn danger sm"
                    disabled={!agentCanExecute || uninstalling}
                    onClick={() => setConfirmDrawerUninstall((v) => !v)}
                  >
                    <Trash2 size={12} />{" "}
                    {removeAgentConfig ? "彻底卸载" : "卸载程序"}
                    {agentPlannedBytes > 0 ? ` · ${fmtBytes(agentPlannedBytes)}` : ""}
                  </button>
                </div>
              </>
            )}
          </>
        )}
      </div>
    </InspectorDrawer>
  );
}
