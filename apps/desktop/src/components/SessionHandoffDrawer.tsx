import { Copy } from "lucide-react";
import { InspectorDrawer } from "./ui/InspectorDrawer";
import { MacPopUpButton } from "./ui/MacPopUpButton";
import type { SessionHandoffReport } from "../types";

export const HANDOFF_TARGET_OPTIONS = [
  { value: "codex", label: "Codex CLI" },
  { value: "claude", label: "Claude Code" },
  { value: "opencode", label: "OpenCode" },
  { value: "gemini", label: "Gemini CLI" },
  { value: "generic", label: "通用 Markdown" },
];

export interface SharedSessionHandoffDrawerProps {
  open?: boolean;
  activeHandoff: SessionHandoffReport | null;
  handoffTarget: string;
  loadingHandoff?: boolean;
  onChangeTarget: (target: string, sessionId: string) => void;
  onClose: () => void;
  onCopy?: (text: string, label: string) => void;
  onSaveHandoff?: (sessionRef: string, targetAgent: string) => Promise<SessionHandoffReport | null>;
  onResumeSession?: (sessionRef: string, terminal?: string) => Promise<void>;
}

export function SessionHandoffDrawer({
  open = true,
  activeHandoff,
  handoffTarget,
  loadingHandoff = false,
  onChangeTarget,
  onClose,
  onCopy,
  onSaveHandoff,
  onResumeSession,
}: SharedSessionHandoffDrawerProps) {
  if (!open || !activeHandoff) return null;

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
          onChange={(next) => onChangeTarget(next, activeHandoff.session_id)}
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
