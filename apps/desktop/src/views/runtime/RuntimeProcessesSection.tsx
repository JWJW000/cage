import { useEffect, useMemo, useState } from "react";
import {
  ChevronRight,
  ExternalLink,
  FolderOpen,
  Play,
  RotateCw,
  Square,
  Terminal,
  Trash2,
} from "lucide-react";
import { InlineMeter } from "../../components/charts/InlineMeter";
import { clickableRowProps } from "../../lib/a11y";
import type { InstalledApp, OrphanProcess, StatusSnapshot } from "../../types";
import { fmtBytes } from "../../utils";
import type { RuntimeTab, SelectedRuntimeItem } from "./types";

interface Props {
  tab: RuntimeTab;
  status: StatusSnapshot;
  orphans: OrphanProcess[];
  devOnly: boolean;
  query: string;
  selected: SelectedRuntimeItem | null;
  primaryTerm: InstalledApp | undefined;
  onSelect: (item: SelectedRuntimeItem) => void;
  onKillPort: (port: number, dryRun: boolean, force: boolean) => void;
  onDockerAction: (id: string, action: "start" | "stop" | "restart") => void;
  onDockerPrune: () => void;
  onKillPid: (pid: number) => void;
  onCleanupOrphans: (dryRun: boolean, pids?: number[]) => void;
  onOpenUrl: (port: number) => void;
  onOpenFolder: (path: string) => void;
  onOpenInApp: (bundleId: string, path: string) => void;
  onCopy: (text: string, label: string) => void;
}

export function RuntimeProcessesSection({
  tab,
  status,
  orphans,
  devOnly,
  query,
  selected,
  primaryTerm,
  onSelect,
  onKillPort,
  onDockerAction,
  onDockerPrune,
  onKillPid,
  onCleanupOrphans,
  onOpenUrl,
  onOpenFolder,
  onOpenInApp,
  onCopy,
}: Props) {
  const [confirmPort, setConfirmPort] = useState<number | null>(null);
  const [confirmDockerPrune, setConfirmDockerPrune] = useState(false);
  const [pruningDocker, setPruningDocker] = useState(false);
  const [busyContainerId, setBusyContainerId] = useState<string | null>(null);
  const [confirmStopContainerId, setConfirmStopContainerId] = useState<string | null>(null);
  const [confirmOrphanPid, setConfirmOrphanPid] = useState<number | null>(null);
  const [confirmBatchOrphans, setConfirmBatchOrphans] = useState(false);

  useEffect(() => {
    setConfirmBatchOrphans(false);
    setConfirmOrphanPid(null);
    setConfirmStopContainerId(null);
  }, [tab]);

  const visiblePorts = useMemo(() => {
    const q = query.trim().toLowerCase();
    return status.ports.filter((p) => {
      if (devOnly && !p.is_dev) return false;
      if (!q) return true;
      return (
        String(p.port).includes(q) ||
        p.framework.toLowerCase().includes(q) ||
        p.process_name.toLowerCase().includes(q) ||
        (p.git_repo ?? "").toLowerCase().includes(q) ||
        (p.cwd ?? "").toLowerCase().includes(q)
      );
    });
  }, [status.ports, devOnly, query]);

  const visibleContainers = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return status.audit.docker.containers;
    return status.audit.docker.containers.filter(
      (c) =>
        c.name.toLowerCase().includes(q) ||
        c.image.toLowerCase().includes(q) ||
        c.ports.toLowerCase().includes(q)
    );
  }, [status.audit.docker.containers, query]);

  const visibleAiProcesses = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return status.audit.ai_processes;
    return status.audit.ai_processes.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        p.kind.toLowerCase().includes(q) ||
        String(p.pid).includes(q)
    );
  }, [status.audit.ai_processes, query]);

  const maxPortMem = Math.max(100 * 1024 * 1024, ...visiblePorts.map((p) => p.memory_bytes));
  const maxAiMem = Math.max(
    100 * 1024 * 1024,
    ...status.audit.ai_processes.map((p) => p.memory_bytes)
  );

  return (
    <>
      {(tab === "all" || tab === "ports") && (
        <div>
          <div className="group-caption">
            开发端口 · {visiblePorts.length} ·{" "}
            {fmtBytes(visiblePorts.reduce((sum, p) => sum + p.memory_bytes, 0))}
          </div>
          <div className="inset-group">
            {visiblePorts.length === 0 ? (
              <div className="list-row muted" style={{ justifyContent: "center", padding: 24 }}>
                暂无匹配的监听端口
              </div>
            ) : (
              visiblePorts.map((p) => {
                const isSel =
                  selected?.kind === "port" &&
                  selected.data.port === p.port &&
                  selected.data.pid === p.pid;
                return (
                  <div
                    key={`${p.port}-${p.pid}`}
                    className={`list-row clickable ${isSel ? "selected" : ""}`}
                    onClick={() => onSelect({ kind: "port", data: p })}
                    {...clickableRowProps(() => onSelect({ kind: "port", data: p }))}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0, flex: 1, overflow: "hidden" }}>
                      <span className={`dot ${p.is_dev ? "emerald" : "muted"}`} />
                      <button
                        type="button"
                        className="mono"
                        style={{
                          width: 56,
                          fontWeight: 700,
                          color: "var(--accent)",
                          flexShrink: 0,
                          background: "none",
                          border: "none",
                          padding: 0,
                          textAlign: "left",
                          cursor: "pointer",
                          fontSize: "inherit",
                        }}
                        onClick={(e) => {
                          e.stopPropagation();
                          onCopy(`http://localhost:${p.port}`, "端口地址");
                        }}
                        title="点击复制 localhost 地址"
                        aria-label={`复制端口 ${p.port} 地址`}
                      >
                        :{p.port}
                      </button>
                      <span className={`tag ${p.is_dev ? "accent" : "muted"}`} style={{ flexShrink: 0 }}>
                        {p.framework}
                      </span>
                      <span className="truncate" style={{ fontWeight: 500, minWidth: 0 }}>
                        {p.git_repo ? p.git_repo : p.process_name}
                      </span>
                      {!selected && (
                        <span className="muted mono truncate" style={{ fontSize: 11.5, flexShrink: 0 }}>
                          PID {p.pid}
                        </span>
                      )}
                    </div>

                    <div style={{ display: "flex", alignItems: "center", gap: 10, flexShrink: 0 }}>
                      <div style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                        {!selected && <InlineMeter ratio={p.memory_bytes / maxPortMem} />}
                        <span className="mono secondary" style={{ width: 64, textAlign: "right", fontSize: 12 }}>
                          {fmtBytes(p.memory_bytes)}
                        </span>
                      </div>

                      {confirmPort === p.port ? (
                        <span
                          style={{ display: "inline-flex", gap: 4 }}
                          onClick={(e) => e.stopPropagation()}
                        >
                          <button className="btn danger sm" onClick={() => { onKillPort(p.port, false, false); setConfirmPort(null); }}>
                            终止
                          </button>
                          <button className="btn danger sm" onClick={() => { onKillPort(p.port, false, true); setConfirmPort(null); }}>
                            强杀
                          </button>
                          <button className="btn ghost sm" onClick={() => setConfirmPort(null)}>
                            取消
                          </button>
                        </span>
                      ) : (
                        <>
                          <span
                            className="row-actions-hover"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <button className="icon-btn" title="浏览器打开" onClick={() => onOpenUrl(p.port)}>
                              <ExternalLink size={13} />
                            </button>
                            {p.cwd && p.cwd !== "/" && (
                              <button className="icon-btn" title="在访达中打开" onClick={() => onOpenFolder(p.cwd!)}>
                                <FolderOpen size={13} />
                              </button>
                            )}
                            {p.cwd && p.cwd !== "/" && primaryTerm && (
                              <button
                                className="icon-btn"
                                title={`在 ${primaryTerm.name} 中打开`}
                                onClick={() => onOpenInApp(primaryTerm.bundle_id, p.cwd!)}
                              >
                                <Terminal size={13} />
                              </button>
                            )}
                            <button
                              className="icon-btn"
                              style={{ color: "var(--coral)" }}
                              title="释放端口"
                              onClick={() => setConfirmPort(p.port)}
                            >
                              <Trash2 size={13} />
                            </button>
                          </span>
                          <ChevronRight size={14} className="row-chevron" />
                        </>
                      )}
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}

      {(tab === "all" || tab === "docker") && (
        <div>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 6 }}>
            <span className="group-caption" style={{ paddingBottom: 0 }}>
              Docker 容器 · {status.audit.docker.running_containers} 运行 / {status.audit.docker.stopped_containers} 停止
            </span>
            {status.audit.docker.available && status.audit.docker.stopped_containers > 0 && (
              confirmDockerPrune ? (
                <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <button
                    type="button"
                    className="btn ghost sm"
                    onClick={() => setConfirmDockerPrune(false)}
                  >
                    取消
                  </button>
                  <button
                    type="button"
                    className="btn danger sm"
                    disabled={pruningDocker}
                    onClick={async () => {
                      if (pruningDocker) return;
                      setPruningDocker(true);
                      try {
                        await onDockerPrune();
                        setConfirmDockerPrune(false);
                      } finally {
                        setPruningDocker(false);
                      }
                    }}
                  >
                    {pruningDocker ? "清理中" : "确认清理"}
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  className="btn danger sm"
                  onClick={() => setConfirmDockerPrune(true)}
                >
                  清理已停止容器 · {status.audit.docker.stopped_containers}
                </button>
              )
            )}
          </div>
          <div className="inset-group">
            {!status.audit.docker.available ? (
              <div className="list-row muted" style={{ justifyContent: "center", padding: 20 }}>
                Docker 服务未启动或未安装
              </div>
            ) : visibleContainers.length === 0 ? (
              <div className="list-row muted" style={{ justifyContent: "center", padding: 20 }}>
                {query.trim() ? "无匹配的 Docker 容器" : "当前无 Docker 容器"}
              </div>
            ) : (
              visibleContainers.map((c) => {
                const running = c.state === "running";
                const isSel = selected?.kind === "docker" && selected.data.id === c.id;
                return (
                  <div
                    key={c.id}
                    className={`list-row clickable ${isSel ? "selected" : ""}`}
                    onClick={() => onSelect({ kind: "docker", data: c })}
                    {...clickableRowProps(() => onSelect({ kind: "docker", data: c }))}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0, flex: 1 }}>
                      <span className={`dot ${running ? "emerald" : "hollow"}`} />
                      <strong className="truncate">{c.name}</strong>
                      <span className="muted mono truncate" style={{ fontSize: 11.5 }}>
                        {c.image}
                      </span>
                    </div>
                    <div style={{ display: "flex", alignItems: "center", gap: 10, flexShrink: 0 }}>
                      <span
                        className="muted mono truncate"
                        style={{ fontSize: 11.5, maxWidth: selected ? 110 : 190 }}
                        title={c.ports || c.status}
                      >
                        {c.ports || c.status}
                      </span>
                      <span
                        className="row-actions-hover"
                        onClick={(e) => e.stopPropagation()}
                      >
                        {running ? (
                          <>
                            <button
                              className="icon-btn"
                              title="重启容器"
                              disabled={busyContainerId !== null}
                              onClick={async () => {
                                if (busyContainerId !== null) return;
                                setBusyContainerId(c.id);
                                try {
                                  await onDockerAction(c.id, "restart");
                                } finally {
                                  setBusyContainerId((prev) => (prev === c.id ? null : prev));
                                }
                              }}
                            >
                              <RotateCw size={13} />
                            </button>
                            {confirmStopContainerId === c.id ? (
                              <>
                                <button
                                  className="btn danger sm"
                                  disabled={busyContainerId !== null}
                                  onClick={async () => {
                                    if (busyContainerId !== null) return;
                                    setBusyContainerId(c.id);
                                    setConfirmStopContainerId(null);
                                    try {
                                      await onDockerAction(c.id, "stop");
                                    } finally {
                                      setBusyContainerId((prev) => (prev === c.id ? null : prev));
                                    }
                                  }}
                                >
                                  确认停止
                                </button>
                                <button
                                  className="btn ghost sm"
                                  onClick={() => setConfirmStopContainerId(null)}
                                >
                                  取消
                                </button>
                              </>
                            ) : (
                              <button
                                className="icon-btn"
                                style={{ color: "var(--coral)" }}
                                title="停止容器"
                                aria-label={`停止容器 ${c.name}`}
                                disabled={busyContainerId !== null}
                                onClick={() => setConfirmStopContainerId(c.id)}
                              >
                                <Square size={12} />
                              </button>
                            )}
                          </>
                        ) : (
                          <button
                            className="icon-btn"
                            style={{ color: "var(--emerald)" }}
                            title="启动容器"
                            disabled={busyContainerId !== null}
                            onClick={async () => {
                              if (busyContainerId !== null) return;
                              setBusyContainerId(c.id);
                              try {
                                await onDockerAction(c.id, "start");
                              } finally {
                                setBusyContainerId((prev) => (prev === c.id ? null : prev));
                              }
                            }}
                          >
                            <Play size={13} />
                          </button>
                        )}
                      </span>
                      <ChevronRight size={14} className="row-chevron" />
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}

      {(tab === "all" || tab === "ai") && (
        <div>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, marginBottom: 6, flexWrap: "wrap" }}>
            <span className="group-caption" style={{ paddingBottom: 0 }}>
              AI 后台进程 · {visibleAiProcesses.length}
            </span>
            <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
              <span className="muted mono" style={{ fontSize: 11.5 }}>
                孤儿进程 · {orphans.length}
                {orphans.length > 0
                  ? ` · ${fmtBytes(orphans.reduce((acc, o) => acc + o.memory_kb * 1024, 0))}`
                  : ""}
              </span>
              <button
                className="btn sm"
                disabled={orphans.length === 0}
                onClick={() => onCleanupOrphans(true)}
              >
                演练预览
              </button>
              {confirmBatchOrphans ? (
                <>
                  <button
                    className="btn danger sm"
                    onClick={() => {
                      onCleanupOrphans(false);
                      setConfirmBatchOrphans(false);
                    }}
                  >
                    确认清理 · {orphans.length}
                  </button>
                  <button
                    className="btn ghost sm"
                    onClick={() => setConfirmBatchOrphans(false)}
                  >
                    取消
                  </button>
                </>
              ) : (
                <button
                  className="btn danger sm"
                  disabled={orphans.length === 0}
                  onClick={() => setConfirmBatchOrphans(true)}
                >
                  <Trash2 size={12} /> 清理孤儿
                </button>
              )}
            </div>
          </div>
          <div className="inset-group">
            {visibleAiProcesses.length === 0 ? (
              <div className="list-row muted" style={{ justifyContent: "center", padding: 20 }}>
                {query.trim() ? "无匹配的 AI 进程" : "当前无活跃 AI / MCP 进程"}
              </div>
            ) : (
              visibleAiProcesses.map((p) => {
                const isSel = selected?.kind === "ai" && selected.data.pid === p.pid;
                return (
                  <div
                    key={p.pid}
                    className={`list-row clickable ${isSel ? "selected" : ""}`}
                    onClick={() => onSelect({ kind: "ai", data: p })}
                    {...clickableRowProps(() => onSelect({ kind: "ai", data: p }))}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0, flex: 1 }}>
                      <span className={`dot ${p.telemetry_flags.length > 0 ? "coral" : p.is_orphan ? "amber" : "indigo"}`} />
                      <strong className="truncate">{p.name}</strong>
                      <span className="tag muted" style={{ flexShrink: 0 }}>{p.kind}</span>
                      {p.is_orphan && <span className="tag amber" style={{ flexShrink: 0 }}>孤儿进程</span>}
                      {p.telemetry_flags.length > 0 && <span className="tag coral" style={{ flexShrink: 0 }}>存在遥测外联</span>}
                    </div>
                    <div style={{ display: "flex", alignItems: "center", gap: 10, flexShrink: 0 }}>
                      <span className="muted mono" style={{ fontSize: 11.5 }}>
                        {p.outbound_endpoints.length} 个外联
                      </span>
                      {!selected && <InlineMeter ratio={p.memory_bytes / maxAiMem} />}
                      <span className="mono secondary" style={{ width: 64, textAlign: "right", fontSize: 12 }}>
                        {fmtBytes(p.memory_bytes)}
                      </span>
                      {p.is_orphan ? (
                        confirmOrphanPid === p.pid ? (
                          <span
                            style={{ display: "inline-flex", gap: 4 }}
                            onClick={(e) => e.stopPropagation()}
                          >
                            <button
                              className="btn danger sm"
                              onClick={() => {
                                onKillPid(p.pid);
                                setConfirmOrphanPid(null);
                              }}
                            >
                              确认清理
                            </button>
                            <button
                              className="btn ghost sm"
                              onClick={() => setConfirmOrphanPid(null)}
                            >
                              取消
                            </button>
                          </span>
                        ) : (
                          <button
                            className="btn ghost sm"
                            onClick={(e) => {
                              e.stopPropagation();
                              setConfirmOrphanPid(p.pid);
                            }}
                          >
                            清理
                          </button>
                        )
                      ) : (
                        <ChevronRight size={14} className="muted" />
                      )}
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}
    </>
  );
}
