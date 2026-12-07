import { useEffect, useState } from "react";
import { ExternalLink, FolderOpen } from "lucide-react";
import { InspectorDrawer } from "../../components/ui/InspectorDrawer";
import type { InstalledApp, StatusSnapshot } from "../../types";
import { fmtBytes } from "../../utils";
import type { SelectedRuntimeItem } from "./types";

interface Props {
  selected: SelectedRuntimeItem | null;
  installedApps: StatusSnapshot["installed_apps"];
  primaryIde: InstalledApp | undefined;
  onClose: () => void;
  onKillPort: (port: number, dryRun: boolean, force: boolean) => Promise<void> | void;
  onDockerAction: (id: string, action: "start" | "stop" | "restart") => Promise<void> | void;
  onKillPid: (pid: number) => Promise<void> | void;
  onOpenUrl: (port: number) => void;
  onOpenFolder: (path: string) => void;
  onOpenInApp: (bundleId: string, path: string) => void;
}

export function RuntimeInspectorDrawer({
  selected,
  installedApps,
  primaryIde,
  onClose,
  onKillPort,
  onDockerAction,
  onKillPid,
  onOpenUrl,
  onOpenFolder,
  onOpenInApp,
}: Props) {
  const [confirmDrawerAction, setConfirmDrawerAction] = useState<
    null | "port-term" | "port-kill" | "docker-stop" | "ai-kill"
  >(null);
  const [busyAction, setBusyAction] = useState(false);

  const selectedStableKey = !selected
    ? null
    : selected.kind === "port"
      ? `port:${selected.data.port}:${selected.data.pid}`
      : selected.kind === "docker"
        ? `docker:${selected.data.id}`
        : `ai:${selected.data.pid}`;

  useEffect(() => {
    setConfirmDrawerAction(null);
    setBusyAction(false);
  }, [selectedStableKey]);

  const runDrawerAction = async (fn: () => Promise<void> | void) => {
    if (busyAction) return;
    setBusyAction(true);
    try {
      await fn();
    } finally {
      setBusyAction(false);
    }
  };

  if (!selected) return null;

  return (
    <InspectorDrawer
      title={
        selected.kind === "port"
          ? `:${selected.data.port} · ${selected.data.framework}`
          : selected.kind === "docker"
          ? selected.data.name
          : `${selected.data.name} · PID ${selected.data.pid}`
      }
      onClose={() => {
        setConfirmDrawerAction(null);
        onClose();
      }}
    >
      {selected.kind === "port" && (
        <>
          <div className="kv-block">
            <span className="kv-label">监听地址与进程</span>
            <div className="kv-code">
              {selected.data.address}:{selected.data.port} · PID {selected.data.pid} · 内存{" "}
              {fmtBytes(selected.data.memory_bytes)}
            </div>
          </div>
          {selected.data.cwd && (
            <div className="kv-block">
              <span className="kv-label">工作目录</span>
              <div className="kv-code">{selected.data.cwd}</div>
            </div>
          )}
          {selected.data.command && (
            <div className="kv-block">
              <span className="kv-label">完整启动命令</span>
              <div className="kv-code">{selected.data.command}</div>
            </div>
          )}
          <div className="kv-block">
            <span className="kv-label">快捷打开</span>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
              <button className="btn sm" onClick={() => onOpenUrl(selected.data.port)}>
                <ExternalLink size={12} /> 浏览器
              </button>
              {selected.data.cwd && selected.data.cwd !== "/" && (
                <>
                  <button className="btn sm" onClick={() => onOpenFolder(selected.data.cwd!)}>
                    <FolderOpen size={12} /> 访达
                  </button>
                  {installedApps.map((app) => (
                    <button
                      key={app.id}
                      className="btn sm"
                      onClick={() => onOpenInApp(app.bundle_id, selected.data.cwd!)}
                    >
                      {app.name}
                    </button>
                  ))}
                </>
              )}
            </div>
          </div>
          <div style={{ borderTop: "1px solid var(--hairline)", paddingTop: 12, display: "flex", gap: 6, flexWrap: "wrap" }}>
            <button
              className="btn sm"
              disabled={busyAction}
              onClick={() => void runDrawerAction(() => onKillPort(selected.data.port, true, false))}
            >
              安全演练
            </button>
            {confirmDrawerAction === "port-term" ? (
              <>
                <button
                  className="btn danger sm"
                  disabled={busyAction}
                  onClick={() => {
                    setConfirmDrawerAction(null);
                    void runDrawerAction(() => onKillPort(selected.data.port, false, false));
                  }}
                >
                  确认终止 :{selected.data.port}
                </button>
                <button className="btn ghost sm" disabled={busyAction} onClick={() => setConfirmDrawerAction(null)}>
                  取消
                </button>
              </>
            ) : confirmDrawerAction === "port-kill" ? (
              <>
                <button
                  className="btn danger sm"
                  disabled={busyAction}
                  onClick={() => {
                    setConfirmDrawerAction(null);
                    void runDrawerAction(() => onKillPort(selected.data.port, false, true));
                  }}
                >
                  确认强杀 :{selected.data.port}
                </button>
                <button className="btn ghost sm" disabled={busyAction} onClick={() => setConfirmDrawerAction(null)}>
                  取消
                </button>
              </>
            ) : (
              <>
                <button className="btn danger sm" disabled={busyAction} onClick={() => setConfirmDrawerAction("port-term")}>
                  优雅终止
                </button>
                <button className="btn danger sm" disabled={busyAction} onClick={() => setConfirmDrawerAction("port-kill")}>
                  强制结束
                </button>
              </>
            )}
          </div>
        </>
      )}

      {selected.kind === "docker" && (
        <>
          <div className="kv-block">
            <span className="kv-label">容器镜像</span>
            <div className="kv-code">{selected.data.image}</div>
          </div>
          <div className="kv-block">
            <span className="kv-label">容器 ID 与状态</span>
            <div className="kv-code">
              {selected.data.id} · {selected.data.status}
            </div>
          </div>
          {selected.data.ports && (
            <div className="kv-block">
              <span className="kv-label">端口映射</span>
              <div className="kv-code">{selected.data.ports}</div>
            </div>
          )}
          <div style={{ display: "flex", gap: 6, marginTop: 4, flexWrap: "wrap" }}>
            {selected.data.state === "running" ? (
              <>
                <button
                  className="btn sm"
                  disabled={busyAction}
                  onClick={() => void runDrawerAction(() => onDockerAction(selected.data.id, "restart"))}
                >
                  重启容器
                </button>
                {confirmDrawerAction === "docker-stop" ? (
                  <>
                    <button
                      className="btn danger sm"
                      disabled={busyAction}
                      onClick={() => {
                        setConfirmDrawerAction(null);
                        void runDrawerAction(() => onDockerAction(selected.data.id, "stop"));
                      }}
                    >
                      确认停止
                    </button>
                    <button className="btn ghost sm" disabled={busyAction} onClick={() => setConfirmDrawerAction(null)}>
                      取消
                    </button>
                  </>
                ) : (
                  <button className="btn danger sm" disabled={busyAction} onClick={() => setConfirmDrawerAction("docker-stop")}>
                    停止容器
                  </button>
                )}
              </>
            ) : (
              <button
                className="btn primary sm"
                disabled={busyAction}
                onClick={() => void runDrawerAction(() => onDockerAction(selected.data.id, "start"))}
              >
                启动容器
              </button>
            )}
          </div>
        </>
      )}

      {selected.kind === "ai" && (
        <>
          <div className="kv-block">
            <span className="kv-label">进程类型与内存</span>
            <div className="kv-code">
              {selected.data.kind} · PID {selected.data.pid} · {fmtBytes(selected.data.memory_bytes)}
            </div>
          </div>
          <div className="kv-block">
            <span className="kv-label">外部连接 · {selected.data.outbound_endpoints.length}</span>
            {selected.data.outbound_endpoints.length === 0 ? (
              <div className="muted" style={{ fontSize: 12 }}>当前无外部 TCP 连接</div>
            ) : (
              <div className="kv-code">
                {selected.data.outbound_endpoints.join("\n")}
              </div>
            )}
          </div>
          {selected.data.telemetry_flags.length > 0 && (
            <div className="kv-block">
              <span className="kv-label">遥测告警</span>
              <div className="kv-code" style={{ color: "var(--coral)" }}>
                {selected.data.telemetry_flags.join("\n")}
              </div>
            </div>
          )}
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            {confirmDrawerAction === "ai-kill" ? (
              <>
                <button
                  className="btn danger sm"
                  disabled={busyAction}
                  onClick={() => {
                    setConfirmDrawerAction(null);
                    void runDrawerAction(() => onKillPid(selected.data.pid));
                  }}
                >
                  确认结束 PID {selected.data.pid}
                </button>
                <button className="btn ghost sm" disabled={busyAction} onClick={() => setConfirmDrawerAction(null)}>
                  取消
                </button>
              </>
            ) : (
              <button
                className="btn danger sm"
                disabled={busyAction}
                title={`终止进程 PID ${selected.data.pid}`}
                onClick={() => setConfirmDrawerAction("ai-kill")}
              >
                结束进程
              </button>
            )}
            {primaryIde && (
              <span className="muted" style={{ fontSize: 11, alignSelf: "center" }}>
                主 IDE: {primaryIde.name}
              </span>
            )}
          </div>
        </>
      )}
    </InspectorDrawer>
  );
}
