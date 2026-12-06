import { useState } from "react";
import { Activity, Copy, ExternalLink, Square } from "lucide-react";
import { InlineMeter } from "../../components/charts/InlineMeter";
import { InspectorDrawer } from "../../components/ui/InspectorDrawer";
import { MacPopUpButton } from "../../components/ui/MacPopUpButton";
import type {
  CageConfig,
  LiveAgentSession,
  LiveSessionsReport,
  SessionHandoffReport,
} from "../../types";
import { fmtMoney, fmtTokens } from "../../utils";

const HANDOFF_TARGET_OPTIONS = [
  { value: "codex", label: "Codex CLI" },
  { value: "claude", label: "Claude Code" },
  { value: "opencode", label: "OpenCode" },
  { value: "gemini", label: "Gemini CLI" },
  { value: "generic", label: "通用 Markdown" },
];

function fmtIdle(secs: number): string {
  if (secs < 60) return `${secs}s`;
  const m = Math.floor(secs / 60);
  if (m < 60) return `${m}m`;
  return `${Math.floor(m / 60)}h${m % 60}m`;
}

interface LiveSessionsCardProps {
  config: CageConfig;
  liveSessions: LiveSessionsReport;
  loadingHandoff: boolean;
  onOpenHandoff?: (sessionRef: string) => void;
  onResumeSession?: (sessionRef: string, terminal?: string) => Promise<void>;
  onFocusSession?: (s: LiveAgentSession) => void;
  onKillSession?: (pid: number) => void;
  onOpenProjectMemory?: (projectPath: string) => void;
  onCopy?: (text: string, label: string) => void;
}

export function OverviewLiveSessionsCard({
  config,
  liveSessions,
  loadingHandoff,
  onOpenHandoff,
  onResumeSession,
  onFocusSession,
  onKillSession,
  onOpenProjectMemory,
  onCopy,
}: LiveSessionsCardProps) {
  const [confirmKillPid, setConfirmKillPid] = useState<number | null>(null);
  const [sessionsExpanded, setSessionsExpanded] = useState(false);

  return (
    <section className="card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 7, fontWeight: 600, fontSize: 13 }}>
          <Activity size={14} style={{ color: "var(--accent)" }} />
          <span>实时会话指挥台 · {liveSessions.total_count}</span>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          {liveSessions.waiting_count > 0 && (
            <span className="tag amber">审批等待 · {liveSessions.waiting_count}</span>
          )}
          {liveSessions.working_count > 0 && (
            <span className="tag emerald">运行中 · {liveSessions.working_count}</span>
          )}
          {liveSessions.stalled_count > 0 && (
            <span className="tag coral">疑似卡住 · {liveSessions.stalled_count}</span>
          )}
          {liveSessions.sessions.length > 2 && (
            <button
              className="btn ghost sm"
              onClick={() => setSessionsExpanded((v) => !v)}
            >
              {sessionsExpanded ? "收起" : `展开全部 · ${liveSessions.sessions.length}`}
            </button>
          )}
        </div>
      </div>

      <div className="inset-group" style={{ boxShadow: "none" }}>
        {(sessionsExpanded ? liveSessions.sessions : liveSessions.sessions.slice(0, 2)).map((s) => {
          const stTone =
            s.state === "waiting_approval"
              ? "amber"
              : s.state === "working"
              ? "emerald"
              : s.state === "stalled"
              ? "coral"
              : "muted";
          const stLabel =
            s.state === "waiting_approval"
              ? "审批等待"
              : s.state === "working"
              ? "运行中"
              : s.state === "stalled"
              ? "疑似卡住"
              : "空闲";
          const sessCost = s.session_cost_usd ?? 0;
          const cachePct = s.cache_hit_pct ?? 0;
          const telemetryLine = `${s.model ?? "—"} · ${s.turns} 轮 · 上下文 ${fmtTokens(s.context_tokens)}${cachePct > 0 ? ` · 缓存命中 ${cachePct}%` : ""} · 距上次 ${fmtIdle(s.idle_secs)}`;
          return (
            <div key={s.id} className="list-row" style={{ gap: 10 }}>
              <div style={{ minWidth: 0, flex: 1 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
                  <span className={`tag ${stTone}`}>{stLabel}</span>
                  <strong style={{ fontSize: 12.5 }}>{s.agent_name}</strong>
                  <span className="mono truncate" style={{ fontSize: 12 }}>
                    {s.project_name}
                  </span>
                  {s.git_branch && (
                    <span className="tag muted mono">{s.git_branch}</span>
                  )}
                  {s.last_tool && (
                    <span className="muted mono" style={{ fontSize: 11 }}>
                      {s.last_tool}
                    </span>
                  )}
                  {sessCost >= 0.01 && (
                    <span className="muted mono" style={{ fontSize: 11 }}>
                      {fmtMoney(sessCost, config)}
                    </span>
                  )}
                </div>
                <div className="muted mono truncate" style={{ fontSize: 11, marginTop: 3 }}>
                  {s.attention_message ? `${s.attention_message} · ${telemetryLine}` : telemetryLine}
                </div>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0, flexWrap: "wrap" }}>
                {onOpenHandoff && (
                  <button
                    type="button"
                    className="btn ghost sm"
                    disabled={loadingHandoff}
                    title="生成跨 Agent 会话交接摘要"
                    onClick={() => onOpenHandoff(s.id)}
                  >
                    交接
                  </button>
                )}
                {onResumeSession && (
                  <button
                    type="button"
                    className="btn ghost sm"
                    title="在新终端继续此会话"
                    onClick={() => onResumeSession(s.id)}
                  >
                    继续
                  </button>
                )}
                {onFocusSession && (
                  <button
                    className="btn ghost sm"
                    title="聚焦终端或编辑器窗口"
                    onClick={() => onFocusSession(s)}
                  >
                    <ExternalLink size={11} /> 聚焦
                  </button>
                )}
                {onOpenProjectMemory && s.project_path && s.project_path !== "unknown" && (
                  <button
                    className="btn ghost sm"
                    title="查看该项目记忆与图谱"
                    onClick={() => onOpenProjectMemory(s.project_path)}
                  >
                    记忆
                  </button>
                )}
                {s.context_pct >= 80 && onCopy && (
                  <button
                    className="btn ghost sm"
                    title="复制压缩上下文指令"
                    onClick={() => onCopy("/compact", "/compact")}
                  >
                    <Copy size={11} /> /compact
                  </button>
                )}
                {s.pid && onKillSession && (
                  confirmKillPid === s.pid ? (
                    <>
                      <button
                        className="btn ghost sm"
                        onClick={() => setConfirmKillPid(null)}
                      >
                        取消
                      </button>
                      <button
                        className="btn danger sm"
                        onClick={() => {
                          onKillSession(s.pid!);
                          setConfirmKillPid(null);
                        }}
                      >
                        确认终止
                      </button>
                    </>
                  ) : (
                    <button
                      className="btn ghost sm"
                      title={`终止进程 PID ${s.pid}`}
                      onClick={() => setConfirmKillPid(s.pid)}
                    >
                      <Square size={10} /> 终止
                    </button>
                  )
                )}
                <div style={{ width: 82, flexShrink: 0, display: "flex", flexDirection: "column", gap: 3 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", fontSize: 10.5 }}>
                    <span className="muted">上下文</span>
                    <span className="mono" style={{ fontWeight: 600 }}>
                      {s.context_pct}%
                    </span>
                  </div>
                  <InlineMeter ratio={s.context_pct / 100} width={82} />
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}

interface HandoffDrawerProps {
  activeHandoff: SessionHandoffReport;
  handoffTarget: string;
  loadingHandoff?: boolean;
  onChangeTarget: (next: string) => void;
  onClose: () => void;
  onCopy?: (text: string, label: string) => void;
  onSaveHandoff?: (sessionRef: string, targetAgent: string) => Promise<SessionHandoffReport | null>;
  onResumeSession?: (sessionRef: string, terminal?: string) => Promise<void>;
}

export function OverviewHandoffDrawer({
  activeHandoff,
  handoffTarget,
  loadingHandoff = false,
  onChangeTarget,
  onClose,
  onCopy,
  onSaveHandoff,
  onResumeSession,
}: HandoffDrawerProps) {
  return (
    <InspectorDrawer
      title={`会话交接 · ${activeHandoff.project_name}`}
      onClose={onClose}
    >
      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
        <span className="tag emerald">已脱敏 · {activeHandoff.char_count} 字符</span>
        <span className="tag indigo">{activeHandoff.source_agent}</span>
        {activeHandoff.branch && (
          <span className="tag muted mono">{activeHandoff.branch}</span>
        )}
      </div>

      <div className="kv-block">
        <span className="kv-label">目标 Agent</span>
        <MacPopUpButton
          value={handoffTarget}
          options={HANDOFF_TARGET_OPTIONS}
          onChange={onChangeTarget}
        />
      </div>

      <div className="kv-block">
        <span className="kv-label">{loadingHandoff ? "正在生成交接提示词…" : "交接提示词预览"}</span>
        <pre
          className="kv-code"
          style={{
            maxHeight: 320,
            overflow: "auto",
            margin: 0,
            whiteSpace: "pre-wrap",
            opacity: loadingHandoff ? 0.5 : 1,
          }}
        >
          {activeHandoff.prompt_markdown}
        </pre>
      </div>

      <div style={{ display: "flex", gap: 6, flexWrap: "wrap", paddingTop: 4 }}>
        {onCopy && (
          <button
            type="button"
            className="btn primary sm"
            disabled={loadingHandoff}
            onClick={() => onCopy(activeHandoff.prompt_markdown, "交接摘要")}
          >
            <Copy size={12} /> 复制提示词
          </button>
        )}
        {onSaveHandoff && (
          <button
            type="button"
            className="btn sm"
            disabled={loadingHandoff}
            onClick={() => onSaveHandoff(activeHandoff.session_id, handoffTarget)}
          >
            保存交接文件
          </button>
        )}
        {onResumeSession && (
          <button
            type="button"
            className="btn sm"
            onClick={() => onResumeSession(activeHandoff.session_id)}
          >
            在新终端继续
          </button>
        )}
      </div>
    </InspectorDrawer>
  );
}
