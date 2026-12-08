import { useState } from "react";
import {
  ArrowRightLeft,
  Copy,
  Eye,
  Play,
  Square,
  Terminal,
  X,
} from "lucide-react";
import { api, fmtDuration } from "../api";
import { MacToggle } from "../components/ui/MacToggle";
import { ESCAPE_PRIORITY, useEscapeLayer } from "../components/ui/escapeStack";
import type {
  CodingAgentInfo,
  LiveAgentSession,
  SessionReplayReport,
  WorktreeItem,
} from "../types";

interface Props {
  worktree: WorktreeItem;
  sessions: LiveAgentSession[];
  agents: CodingAgentInfo[];
  defaultSandbox: string;
  onRefresh: () => Promise<void>;
  onToast: (msg: string, tone?: "ok" | "err") => void;
}

export function SessionsHandoffTab({
  worktree,
  sessions,
  agents,
  defaultSandbox,
  onRefresh,
  onToast,
}: Props) {
  const [targetAgent, setTargetAgent] = useState<string>(() => {
    const activeId = sessions[0]?.agent_id;
    const alt = agents.find((a) => a.installed && a.id !== activeId);
    return alt?.id ?? agents.find((a) => a.installed)?.id ?? "codex";
  });
  const [note, setNote] = useState("");
  const [useSandbox, setUseSandbox] = useState(defaultSandbox !== "off");
  const [launching, setLaunching] = useState(false);
  const [replay, setReplay] = useState<SessionReplayReport | null>(null);
  const [replayOpen, setReplayOpen] = useState(false);

  useEscapeLayer(replayOpen, ESCAPE_PRIORITY.MODAL, () => setReplayOpen(false));

  const runHandoff = async (launchTerminal: boolean) => {
    setLaunching(true);
    try {
      const res = await api.launchHandoffForWorktree({
        worktree_path: worktree.path,
        session_ref: sessions[0]?.id ?? null,
        target_agent: targetAgent,
        extra_note: note.trim() || null,
        sandbox_profile: useSandbox ? (defaultSandbox !== "off" ? defaultSandbox : "workspace") : "off",
        terminal_id: null,
        launch_terminal: launchTerminal,
      });
      if (!launchTerminal && navigator.clipboard) {
        await navigator.clipboard.writeText(res.prompt_markdown).catch(() => {});
        onToast("已复制接力上下文到剪贴板");
      } else {
        onToast(res.message);
      }
      setNote("");
      await onRefresh();
    } catch (e) {
      onToast(String(e), "err");
    } finally {
      setLaunching(false);
    }
  };

  const openReplay = async (sessionId: string) => {
    try {
      const rep = await api.replaySessionTranscript(sessionId);
      setReplay(rep);
      setReplayOpen(true);
    } catch (e) {
      onToast(String(e), "err");
    }
  };

  return (
    <div className="tab-pane scroll-pane">
      <div className="card">
        <div className="section-head">
          <div className="section-label">
            <ArrowRightLeft size={14} />
            <span>跨 Agent 上下文接力</span>
          </div>
          <div className="toggle-cell compact">
            <span className="secondary">沙箱隔离</span>
            <MacToggle checked={useSandbox} onChange={setUseSandbox} ariaLabel="沙箱隔离" />
          </div>
        </div>

        <div className="agent-chip-row" style={{ marginBottom: 10 }}>
          {agents
            .filter((a) => a.supports_prompt_launch)
            .map((a) => (
              <button
                key={a.id}
                type="button"
                className={`agent-chip ${targetAgent === a.id ? "active" : ""}`}
                onClick={() => setTargetAgent(a.id)}
              >
                <span className={`dot ${a.installed ? "emerald" : "muted"}`} />
                <span>{a.name}</span>
              </button>
            ))}
        </div>

        <textarea
          className="mac-textarea"
          rows={2}
          placeholder="可选：补充给接力 Agent 的下一步指令"
          value={note}
          onChange={(e) => setNote(e.target.value)}
        />

        <div className="row-inline-actions" style={{ marginTop: 10, justifyContent: "flex-end" }}>
          <button
            type="button"
            className="btn"
            disabled={launching}
            onClick={() => runHandoff(false)}
          >
            <Copy size={13} />
            复制上下文
          </button>
          <button
            type="button"
            className="btn primary"
            disabled={launching}
            onClick={() => runHandoff(true)}
          >
            <Play size={13} />
            {launching ? "启动中…" : "在终端接力启动"}
          </button>
        </div>
      </div>

      <div className="group-caption">关联会话 · {sessions.length}</div>
      {sessions.length === 0 ? (
        <div className="card muted" style={{ textAlign: "center", padding: "24px 16px" }}>
          当前工作区暂无活跃 Agent 会话
        </div>
      ) : (
        <div className="inset-group">
          {sessions.map((s) => {
            const dotTone =
              s.state === "waiting_approval"
                ? "amber pulse"
                : s.state === "working"
                ? "emerald pulse"
                : s.state === "stalled"
                ? "coral"
                : "muted";
            const stateLabel =
              s.state === "waiting_approval"
                ? "等待审批"
                : s.state === "working"
                ? "运行中"
                : s.state === "stalled"
                ? "疑似卡住"
                : "空闲";
            return (
              <div key={s.id} className="list-row">
                <div className="col-stack" style={{ minWidth: 0, flex: 1 }}>
                  <div className="row-inline-actions">
                    <span className={`dot ${dotTone}`} />
                    <span style={{ fontWeight: 600 }}>{s.agent_name}</span>
                    <span className="tag muted">{stateLabel}</span>
                    {s.model && <span className="muted mono text-xs">{s.model}</span>}
                  </div>
                  <div className="muted mono text-xs truncate">
                    {s.turns} 轮 · 上下文 {s.context_pct}% · 运行 {fmtDuration(s.active_duration_secs)}
                    {s.last_tool ? ` · ${s.last_tool}` : ""}
                  </div>
                </div>

                <div className="row-inline-actions">
                  <button
                    type="button"
                    className="btn sm"
                    onClick={async () => {
                      try {
                        const msg = await api.focusLiveSession(s.agent_name, s.project_path);
                        onToast(msg);
                      } catch (e) {
                        onToast(String(e), "err");
                      }
                    }}
                  >
                    <Terminal size={12} />
                    聚焦
                  </button>
                  <button
                    type="button"
                    className="btn sm ghost"
                    onClick={() => openReplay(s.id)}
                  >
                    <Eye size={12} />
                    回放
                  </button>
                  <button
                    type="button"
                    className="btn sm ghost"
                    onClick={async () => {
                      try {
                        const res = await api.resumeSessionInTerminal(s.id);
                        onToast(res.message);
                      } catch (e) {
                        onToast(String(e), "err");
                      }
                    }}
                  >
                    恢复
                  </button>
                  {s.pid && (
                    <button
                      type="button"
                      className="btn sm danger"
                      title="停止进程"
                      onClick={async () => {
                        try {
                          const msg = await api.terminateLiveSession(s.pid!, s.start_time, false);
                          onToast(msg);
                          await onRefresh();
                        } catch (e) {
                          onToast(String(e), "err");
                        }
                      }}
                    >
                      <Square size={11} />
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {replayOpen && replay && (
        <div className="modal-backdrop" onMouseDown={() => setReplayOpen(false)}>
          <div
            className="modal-card wide"
            role="dialog"
            aria-modal="true"
            aria-label="会话回放"
            onMouseDown={(e) => e.stopPropagation()}
          >
            <div className="modal-head">
              <div className="modal-title">
                <span>{replay.agent_name}</span>
                <span className="muted mono text-xs">{replay.total_turns} 轮</span>
              </div>
              <button
                type="button"
                className="icon-btn"
                onClick={() => setReplayOpen(false)}
                aria-label="关闭"
              >
                <X size={15} />
              </button>
            </div>
            <div className="replay-body">
              {replay.turns.map((t) => (
                <div key={t.index} className={`replay-turn role-${t.role}`}>
                  <div className="replay-turn-meta">
                    <span className="tag muted">{t.role === "user" ? "用户" : "Agent"}</span>
                    {t.tools.length > 0 && (
                      <span className="muted mono text-xs">{t.tools.join(" · ")}</span>
                    )}
                  </div>
                  <div className="replay-turn-text">{t.text}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
