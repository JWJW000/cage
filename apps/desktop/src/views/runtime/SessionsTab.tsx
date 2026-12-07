import { useEffect, useRef, useState } from "react";
import { ChevronRight, History, Search } from "lucide-react";
import { SegmentedControl } from "../../components/ui/SegmentedControl";
import type { SessionSearchReport } from "../../types";
import { clickableRowProps } from "../../lib/a11y";
import { IS_DEMO } from "../../lib/demoDlp";
import { fmtLocalDateTime } from "../../utils";

interface Props {
  visible: boolean;
  sessionSearch: SessionSearchReport | null;
  searchingSessions: boolean;
  activeReplaySessionId: string | null;
  onSearchSessions?: (query: string, agent?: string, days?: number) => Promise<void>;
  onOpenReplay: (sessionRef: string) => void;
}

const SESSION_AGENT_FILTERS: ReadonlyArray<[string, string]> = [
  ["all", "全部"],
  ["claude", "Claude"],
  ["codex", "Codex"],
  ["opencode", "OpenCode"],
  ["gemini", "Gemini"],
  ["cursor", "Cursor"],
];

export function SessionsTab({
  visible,
  sessionSearch,
  searchingSessions,
  activeReplaySessionId,
  onSearchSessions,
  onOpenReplay,
}: Props) {
  const [sessionQuery, setSessionQuery] = useState("");
  const [sessionAgent, setSessionAgent] = useState<string>("all");
  const [sessionDays, setSessionDays] = useState<string>("30");
  const autoLoadedRef = useRef(false);

  useEffect(() => {
    if (!visible) {
      autoLoadedRef.current = false;
      return;
    }
    if (IS_DEMO && !sessionSearch && !autoLoadedRef.current && onSearchSessions) {
      autoLoadedRef.current = true;
      void onSearchSessions("", undefined, 30);
    }
  }, [visible, sessionSearch, onSearchSessions]);

  const runSessionSearch = (q = sessionQuery, ag = sessionAgent, d = sessionDays) => {
    if (!onSearchSessions) return;
    const daysNum = d === "all" ? undefined : parseInt(d, 10);
    onSearchSessions(q.trim(), ag === "all" ? undefined : ag, daysNum);
  };

  if (!visible) return null;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
          <div style={{ position: "relative", flex: 1, minWidth: 200 }}>
            <input
              className="mac-input"
              style={{ width: "100%" }}
              placeholder="检索跨 Agent 历史会话关键词、文件名或报错..."
              value={sessionQuery}
              onChange={(e) => setSessionQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.nativeEvent.isComposing || e.keyCode === 229) return;
                if (e.key === "Enter") runSessionSearch();
              }}
            />
          </div>
          <SegmentedControl
            value={sessionDays}
            onChange={(d) => {
              setSessionDays(d);
              runSessionSearch(sessionQuery, sessionAgent, d);
            }}
            options={[
              { value: "7", label: "近 7 天" },
              { value: "30", label: "近 30 天" },
              { value: "90", label: "近 90 天" },
              { value: "all", label: "全部" },
            ]}
          />
          <button
            type="button"
            className="btn primary sm"
            disabled={searchingSessions}
            onClick={() => runSessionSearch()}
          >
            <Search size={12} />
            <span>{searchingSessions ? "检索中..." : "检索"}</span>
          </button>
        </div>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
          <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
            {SESSION_AGENT_FILTERS.map(([id, label]) => (
              <button
                key={id}
                type="button"
                className={`btn sm ${sessionAgent === id ? "primary" : "ghost"}`}
                onClick={() => {
                  setSessionAgent(id);
                  runSessionSearch(sessionQuery, id, sessionDays);
                }}
              >
                {label}
              </button>
            ))}
          </div>
          {sessionSearch && (
            <span className="muted mono" style={{ fontSize: 11 }}>
              命中 {sessionSearch.total_hits} · 扫描 {sessionSearch.total_files_scanned} 文件 · {sessionSearch.latency_ms} ms
            </span>
          )}
        </div>
      </div>

      <div className="inset-group">
        {!sessionSearch ? (
          <div className="list-row muted" style={{ justifyContent: "center", padding: 26 }}>
            {searchingSessions ? "正在检索本地多 Agent 会话记录..." : "输入关键词检索历史会话"}
          </div>
        ) : sessionSearch.hits.length === 0 ? (
          <div className="list-row muted" style={{ justifyContent: "center", padding: 26 }}>
            未找到匹配的会话记录
          </div>
        ) : (
          sessionSearch.hits.map((hit) => {
            const isSel = activeReplaySessionId === hit.session_id;
            const replayRef =
              hit.agent_id === "opencode" || hit.agent_id === "cursor"
                ? hit.session_id
                : hit.source_path || hit.session_id;
            return (
              <div
                key={`${hit.agent_id}-${hit.session_id}`}
                className={`list-row clickable ${isSel ? "selected" : ""}`}
                style={{ flexDirection: "column", alignItems: "stretch", gap: 5, padding: "10px 14px" }}
                onClick={() => onOpenReplay(replayRef)}
                {...clickableRowProps(() => onOpenReplay(replayRef))}
              >
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 7, minWidth: 0, flex: 1, flexWrap: "wrap" }}>
                    <History size={13} style={{ color: "var(--accent)", flexShrink: 0 }} />
                    <span className="tag indigo">{hit.agent_name}</span>
                    <strong className="mono truncate" style={{ fontSize: 12.5 }}>{hit.project}</strong>
                    {hit.model && <span className="muted mono" style={{ fontSize: 11 }}>{hit.model}</span>}
                    <span className="tag muted">命中 {hit.matched_turns} 轮</span>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                    <span className="muted mono" style={{ fontSize: 11 }}>
                      {hit.timestamp ? fmtLocalDateTime(hit.timestamp).slice(0, 10) : ""}
                    </span>
                    <ChevronRight size={14} className="muted" />
                  </div>
                </div>
                <div className="secondary" style={{ fontSize: 12, lineHeight: 1.45 }}>
                  {hit.snippet}
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
