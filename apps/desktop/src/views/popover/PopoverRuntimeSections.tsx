import { Activity, ExternalLink, Terminal, Trash2 } from "lucide-react";
import { clickableRowProps } from "../../lib/a11y";
import type {
  LaunchPreset,
  LiveAgentSession,
  LiveSessionsReport,
  TrayPopoverState,
} from "../../types";
import { fmtBytes } from "../../utils";

interface Props {
  state: TrayPopoverState;
  liveSessions: LiveSessionsReport | null;
  popoverLiveSessions: LiveAgentSession[];
  launchPresets: LaunchPreset[];
  launchingPreset: string | null;
  confirmOrphans: boolean;
  cleaningOrphans: boolean;
  onSetConfirmOrphans: (next: boolean) => void;
  onOpenMainWindow: (view?: string) => void;
  onFocusLiveSession: (agentName: string, projectPath: string) => void;
  onOpenPort: (port: number) => void;
  onLaunchPreset: (preset: LaunchPreset) => void;
  onCleanupOrphans: () => void;
}

export function PopoverRuntimeSections({
  state,
  liveSessions,
  popoverLiveSessions,
  launchPresets,
  launchingPreset,
  confirmOrphans,
  cleaningOrphans,
  onSetConfirmOrphans,
  onOpenMainWindow,
  onFocusLiveSession,
  onOpenPort,
  onLaunchPreset,
  onCleanupOrphans,
}: Props) {
  return (
    <>
      {liveSessions && popoverLiveSessions.length > 0 && (
        <section className="popover-card">
          <div className="popover-section-head">
            <span
              className="popover-section-title"
              style={{ cursor: "pointer" }}
              onClick={() => onOpenMainWindow("overview")}
              {...clickableRowProps(() => onOpenMainWindow("overview"))}
            >
              <Activity size={11} style={{ color: "var(--accent)" }} />
              <span>实时会话 · {liveSessions.total_count}</span>
            </span>
            <span className="muted mono" style={{ fontSize: 10 }}>
              {liveSessions.working_count} 活跃 · {liveSessions.stalled_count} 卡住
            </span>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
            {popoverLiveSessions.slice(0, 3).map((s) => {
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
                  ? "审批"
                  : s.state === "working"
                  ? "活跃"
                  : s.state === "stalled"
                  ? "卡住"
                  : "空闲";
              return (
                <button
                  key={s.id}
                  type="button"
                  className="popover-row"
                  style={{
                    width: "100%",
                    border: "none",
                    textAlign: "left",
                    cursor: "pointer",
                    color: "inherit",
                  }}
                  title="点击聚焦终端或编辑器窗口"
                  onClick={() => onFocusLiveSession(s.agent_name, s.project_path)}
                >
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 5 }}>
                      <span className={`tag ${stTone}`} style={{ fontSize: 10, padding: "0 5px" }}>
                        {stLabel}
                      </span>
                      <span className="truncate" style={{ fontSize: 11.5, fontWeight: 500 }}>
                        {s.agent_name} · {s.project_name}
                      </span>
                    </div>
                    <div className="muted mono truncate" style={{ fontSize: 10, marginTop: 2 }}>
                      {s.last_tool ? `${s.last_tool} · ` : ""}上下文 {s.context_pct}%
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        </section>
      )}

      <section className="popover-card">
        <div className="popover-section-head">
          <span
            className="popover-section-title"
            style={{ cursor: "pointer" }}
            onClick={() => onOpenMainWindow("runtime")}
            {...clickableRowProps(() => onOpenMainWindow("runtime"))}
          >
            开发端口 · {state.dev_port_count ?? 0}
          </span>
        </div>
        {state.dev_ports.length === 0 ? (
          <div className="muted" style={{ fontSize: 11.5 }}>
            暂无活跃开发端口
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            {state.dev_ports.slice(0, 4).map((p) => (
              <button
                key={`${p.port}-${p.pid}`}
                type="button"
                className="popover-port-btn"
                onClick={() => onOpenPort(p.port)}
              >
                <span style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
                  <span className="dot emerald" />
                  <span className="mono" style={{ fontWeight: 700, color: "var(--accent)" }}>
                    :{p.port}
                  </span>
                  <span className="truncate" style={{ fontSize: 11.5 }}>
                    {p.framework}
                  </span>
                </span>
                <span style={{ display: "flex", alignItems: "center", gap: 5, flexShrink: 0 }}>
                  <span className="muted truncate" style={{ fontSize: 10.5, maxWidth: 88 }}>
                    {p.git_repo ?? p.process_name}
                  </span>
                  <ExternalLink size={11} className="muted" />
                </span>
              </button>
            ))}
          </div>
        )}
      </section>

      {launchPresets.length > 0 && (
        <section className="popover-card">
          <div className="popover-section-head">
            <span
              className="popover-section-title"
              style={{ cursor: "pointer" }}
              onClick={() => onOpenMainWindow("guard")}
              {...clickableRowProps(() => onOpenMainWindow("guard"))}
            >
              <Terminal size={11} style={{ color: "var(--accent)" }} />
              <span>沙箱快捷启动 · {launchPresets.length}</span>
            </span>
          </div>
          <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
            {launchPresets.slice(0, 4).map((p) => (
              <button
                key={p.name}
                type="button"
                className="btn sm"
                style={{ height: 24, padding: "0 8px", fontSize: 11 }}
                disabled={launchingPreset === p.name}
                title={`${p.agent} · ${p.sandbox_profile}`}
                onClick={() => onLaunchPreset(p)}
              >
                <Terminal size={10} />
                <span>{launchingPreset === p.name ? "启动中" : p.name}</span>
              </button>
            ))}
          </div>
        </section>
      )}

      <section className="popover-card popover-footer-card">
        <div style={{ minWidth: 0 }}>
          <div style={{ fontSize: 11.5, fontWeight: 600 }}>
            孤儿进程 · {state.orphan_count ?? 0}
          </div>
          <div className="muted mono" style={{ fontSize: 10.5 }}>
            {state.orphan_count > 0
              ? `占用 ${fmtBytes(state.orphan_memory_kb * 1024)}`
              : "运行环境干净"}
          </div>
        </div>
        {confirmOrphans ? (
          <div style={{ display: "flex", alignItems: "center", gap: 5, flexShrink: 0 }}>
            <button
              type="button"
              className="btn ghost sm"
              style={{ height: 24, padding: "0 7px", fontSize: 11 }}
              onClick={() => onSetConfirmOrphans(false)}
            >
              取消
            </button>
            <button
              type="button"
              className="btn danger sm"
              style={{ height: 24, padding: "0 9px", fontSize: 11 }}
              disabled={cleaningOrphans}
              onClick={() => {
                onSetConfirmOrphans(false);
                onCleanupOrphans();
              }}
            >
              确认清理
            </button>
          </div>
        ) : (
          <button
            type="button"
            className="btn danger sm"
            style={{ height: 24, padding: "0 9px", fontSize: 11, flexShrink: 0 }}
            disabled={cleaningOrphans || state.orphan_count === 0}
            onClick={() => onSetConfirmOrphans(true)}
          >
            <Trash2 size={11} />
            <span>{cleaningOrphans ? "清理中" : "清理孤儿"}</span>
          </button>
        )}
      </section>
    </>
  );
}
