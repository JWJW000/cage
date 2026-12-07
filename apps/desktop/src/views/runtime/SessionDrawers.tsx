import { useEffect, useRef } from "react";
import { Download } from "lucide-react";
import { InspectorDrawer } from "../../components/ui/InspectorDrawer";
import { MacToggle } from "../../components/ui/MacToggle";
import type { SessionReplayReport, StatusSnapshot } from "../../types";
import { fmtMoney, fmtTokens } from "../../utils";
import { roleLabel } from "./types";

interface ReplayDrawerProps {
  open: boolean;
  activeReplay: SessionReplayReport | null;
  activeReplayRef?: string | null;
  loadingReplay: boolean;
  loadingHandoff: boolean;
  config: StatusSnapshot["config"];
  replayRedact: boolean;
  replayAnon: boolean;
  onChangeReplayRedact: (next: boolean) => void;
  onChangeReplayAnon: (next: boolean) => void;
  onReplaySession?: (
    sessionRef: string,
    redact?: boolean,
    anonymizePaths?: boolean
  ) => Promise<void>;
  onCloseReplay?: () => void;
  onExportSession?: (
    sessionRef: string,
    format: "markdown" | "html",
    redact: boolean,
    anonymizePaths: boolean
  ) => Promise<void>;
  onOpenHandoff?: (sessionRef: string) => void;
  onResumeSession?: (sessionRef: string, terminal?: string) => Promise<void>;
}

export function SessionReplayDrawer({
  open,
  activeReplay,
  activeReplayRef,
  loadingReplay,
  loadingHandoff,
  config,
  replayRedact,
  replayAnon,
  onChangeReplayRedact,
  onChangeReplayAnon,
  onReplaySession,
  onCloseReplay,
  onExportSession,
  onOpenHandoff,
  onResumeSession,
}: ReplayDrawerProps) {
  const canonicalRefBySessionRef = useRef<Map<string, string>>(new Map());
  useEffect(() => {
    if (!activeReplay) return;
    if (activeReplay.agent_id === "opencode") {
      canonicalRefBySessionRef.current.set(activeReplay.session_id, activeReplay.session_id);
      return;
    }
    const candidate = activeReplayRef?.trim();
    if (candidate && !candidate.startsWith("~/")) {
      canonicalRefBySessionRef.current.set(activeReplay.session_id, candidate);
    } else if (activeReplay.source_path && !activeReplay.source_path.startsWith("~/")) {
      canonicalRefBySessionRef.current.set(activeReplay.session_id, activeReplay.source_path);
    }
  }, [activeReplay, activeReplayRef]);

  if (!open || (!activeReplay && !loadingReplay)) return null;

  const replayTargetRef = activeReplay
    ? activeReplay.agent_id === "opencode"
      ? activeReplay.session_id
      : canonicalRefBySessionRef.current.get(activeReplay.session_id) ??
        activeReplayRef ??
        activeReplay.source_path ??
        activeReplay.session_id
    : "";

  return (
    <InspectorDrawer
      title={activeReplay ? `会话回放 · ${activeReplay.project}` : "会话回放加载中..."}
      onClose={() => onCloseReplay?.()}
    >
      {loadingReplay && !activeReplay ? (
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <div className="skeleton" style={{ height: 48 }} />
          <div className="skeleton" style={{ height: 90 }} />
          <div className="skeleton" style={{ height: 90 }} />
        </div>
      ) : activeReplay ? (
        <>
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center", justifyContent: "space-between" }}>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
              <span className="tag indigo">{activeReplay.agent_name}</span>
              {activeReplay.model && <span className="tag muted mono">{activeReplay.model}</span>}
              <span className="tag muted">{activeReplay.total_turns} 轮</span>
              <span className="tag emerald mono">
                {fmtMoney(activeReplay.total_cost_usd, config)}
              </span>
              {activeReplay.total_wasted_usd > 0.01 && (
                <span className="tag coral mono">
                  浪费 {fmtMoney(activeReplay.total_wasted_usd, config)}
                </span>
              )}
            </div>
            {(onOpenHandoff || onResumeSession) && (
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                {onOpenHandoff && (
                  <button
                    type="button"
                    className="btn sm"
                    disabled={loadingHandoff}
                    onClick={() => onOpenHandoff(activeReplay.session_id)}
                  >
                    交接摘要
                  </button>
                )}
                {onResumeSession && (
                  <button
                    type="button"
                    className="btn primary sm"
                    onClick={() => onResumeSession(activeReplay.session_id)}
                  >
                    继续会话
                  </button>
                )}
              </div>
            )}
          </div>

          <div
            className="kv-code"
            style={{
              fontFamily: "var(--font-sans)",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 10,
              flexWrap: "wrap",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
              <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 11.5, cursor: "pointer" }}>
                <span>密钥脱敏</span>
                <MacToggle
                  checked={replayRedact}
                  onChange={(next) => {
                    onChangeReplayRedact(next);
                    onReplaySession?.(replayTargetRef, next, replayAnon);
                  }}
                />
              </label>
              <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 11.5, cursor: "pointer" }}>
                <span>路径匿名</span>
                <MacToggle
                  checked={replayAnon}
                  onChange={(next) => {
                    onChangeReplayAnon(next);
                    onReplaySession?.(replayTargetRef, replayRedact, next);
                  }}
                />
              </label>
            </div>
            {onExportSession && (
              <div style={{ display: "flex", gap: 6 }}>
                <button
                  type="button"
                  className="btn sm"
                  onClick={() =>
                    onExportSession(replayTargetRef, "markdown", replayRedact, replayAnon)
                  }
                >
                  <Download size={11} /> 导出 MD
                </button>
                <button
                  type="button"
                  className="btn sm primary"
                  onClick={() =>
                    onExportSession(replayTargetRef, "html", replayRedact, replayAnon)
                  }
                >
                  <Download size={11} /> 导出 HTML
                </button>
              </div>
            )}
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            {activeReplay.turns.map((turn) => {
              const rl = roleLabel(turn.role);
              return (
                <div
                  key={turn.turn_index}
                  className="kv-code"
                  style={{
                    fontFamily: "var(--font-sans)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 5,
                    borderColor: turn.cache_waste_hint ? "var(--amber-border)" : undefined,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                      <span className={`tag ${rl.tone}`}>{rl.label}</span>
                      <span className="muted mono" style={{ fontSize: 10.5 }}>#{turn.turn_index}</span>
                      {turn.model && (
                        <span className="muted mono" style={{ fontSize: 10.5 }}>{turn.model}</span>
                      )}
                    </div>
                    <div className="muted mono" style={{ fontSize: 10.5 }}>
                      {turn.turn_cost_usd > 0 ? fmtMoney(turn.turn_cost_usd, config) : ""}
                      {turn.input_tokens + turn.cache_read_tokens > 0
                        ? ` · ${fmtTokens(turn.input_tokens + turn.cache_read_tokens + turn.cache_write_tokens)}`
                        : ""}
                    </div>
                  </div>
                  {turn.tools_called.length > 0 && (
                    <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                      {turn.tools_called.map((tc, i) => (
                        <span key={`${tc}-${i}`} className="tag muted mono" style={{ fontSize: 10 }}>
                          {tc}
                        </span>
                      ))}
                    </div>
                  )}
                  {turn.cache_waste_hint && (
                    <div
                      style={{
                        fontSize: 11,
                        color: "var(--amber)",
                        background: "var(--amber-soft)",
                        padding: "4px 7px",
                        borderRadius: 6,
                      }}
                    >
                      {turn.cache_waste_hint}
                      {turn.cache_waste_usd > 0.005
                        ? ` · 浪费 ${fmtMoney(turn.cache_waste_usd, config)}`
                        : ""}
                    </div>
                  )}
                  <div style={{ fontSize: 12, lineHeight: 1.5, whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
                    {turn.text}
                  </div>
                </div>
              );
            })}
          </div>
        </>
      ) : null}
    </InspectorDrawer>
  );
}

export { SessionHandoffDrawer } from "../../components/SessionHandoffDrawer";
