import { useMemo, useState } from "react";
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
import { InlineMeter } from "../components/charts/InlineMeter";
import { InspectorDrawer } from "../components/ui/InspectorDrawer";
import { MacToggle } from "../components/ui/MacToggle";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import type { DockerContainer, InstalledApp, LiveAiProcess, OrphanProcess, PortEntry, StatusSnapshot } from "../types";
import { fmtBytes } from "../utils";

type RuntimeTab = "all" | "ports" | "docker" | "ai";
type SelectedItem =
  | { kind: "port"; data: PortEntry }
  | { kind: "docker"; data: DockerContainer }
  | { kind: "ai"; data: LiveAiProcess };

interface Props {
  status: StatusSnapshot;
  orphans: OrphanProcess[];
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

export function RuntimeView({
  status,
  orphans,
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
  const [tab, setTab] = useState<RuntimeTab>("all");
  const [devOnly, setDevOnly] = useState(true);
  const [query, setQuery] = useState("");
  const [confirmPort, setConfirmPort] = useState<number | null>(null);
  const [selected, setSelected] = useState<SelectedItem | null>(null);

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

  const maxPortMem = Math.max(100 * 1024 * 1024, ...visiblePorts.map((p) => p.memory_bytes));
  const maxAiMem = Math.max(
    100 * 1024 * 1024,
    ...status.audit.ai_processes.map((p) => p.memory_bytes)
  );

  const primaryIde: InstalledApp | undefined = status.installed_apps.find((a) => a.kind === "ide");
  const primaryTerm: InstalledApp | undefined = status.installed_apps.find(
    (a) => a.kind === "terminal"
  );

  return (
    <div className="split-pane">
      <div className="split-main" style={{ gap: 16 }}>
        {/* Filter Bar */}
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
          <SegmentedControl<RuntimeTab>
            value={tab}
            onChange={setTab}
            options={[
              { value: "all", label: "全部" },
              { value: "ports", label: `开发端口 ${status.dev_port_count}` },
              { value: "docker", label: `Docker ${status.audit.docker.containers.length}` },
              { value: "ai", label: `AI 进程 ${status.audit.ai_processes.length}` },
            ]}
          />
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            {(tab === "all" || tab === "ports") && (
              <label style={{ display: "inline-flex", alignItems: "center", gap: 7, fontSize: 12, color: "var(--ink-secondary)", cursor: "pointer" }}>
                <span>仅开发服务</span>
                <MacToggle checked={devOnly} onChange={setDevOnly} />
              </label>
            )}
            <input
              className="mac-input"
              style={{ width: 210, maxWidth: "100%" }}
              placeholder="过滤端口、框架或仓库..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
        </div>

        {/* Ports Section */}
        {(tab === "all" || tab === "ports") && (
          <div>
            <div className="group-caption">
              开发端口 · {visiblePorts.length} · {fmtBytes(status.total_dev_memory_bytes)}
            </div>
            <div className="inset-group">
              {visiblePorts.length === 0 ? (
                <div className="list-row muted" style={{ justifyContent: "center", padding: 24 }}>
                  暂无匹配的监听端口
                </div>
              ) : (
                visiblePorts.map((p) => {
                  const isSel = selected?.kind === "port" && selected.data.port === p.port && selected.data.pid === p.pid;
                  return (
                    <div
                      key={`${p.port}-${p.pid}`}
                      className={`list-row clickable ${isSel ? "selected" : ""}`}
                      onClick={() => setSelected({ kind: "port", data: p })}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0, flex: 1, overflow: "hidden" }}>
                        <span className={`dot ${p.is_dev ? "emerald" : "muted"}`} />
                        <span
                          className="mono"
                          style={{ width: 56, fontWeight: 700, color: "var(--accent)", flexShrink: 0 }}
                          onClick={(e) => {
                            e.stopPropagation();
                            onCopy(`http://localhost:${p.port}`, "端口地址");
                          }}
                          title="点击复制 localhost 地址"
                        >
                          :{p.port}
                        </span>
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

        {/* Docker Section */}
        {(tab === "all" || tab === "docker") && (
          <div>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 6 }}>
              <span className="group-caption" style={{ paddingBottom: 0 }}>
                Docker 容器 · {status.audit.docker.running_containers} 运行 / {status.audit.docker.stopped_containers} 停止
              </span>
              {status.audit.docker.available && status.audit.docker.stopped_containers > 0 && (
                <button className="btn danger sm" onClick={onDockerPrune}>
                  清理已停止容器 · {status.audit.docker.stopped_containers}
                </button>
              )}
            </div>
            <div className="inset-group">
              {!status.audit.docker.available ? (
                <div className="list-row muted" style={{ justifyContent: "center", padding: 20 }}>
                  Docker 服务未启动或未安装
                </div>
              ) : status.audit.docker.containers.length === 0 ? (
                <div className="list-row muted" style={{ justifyContent: "center", padding: 20 }}>
                  当前无 Docker 容器
                </div>
              ) : (
                status.audit.docker.containers.map((c) => {
                  const running = c.state === "running";
                  const isSel = selected?.kind === "docker" && selected.data.id === c.id;
                  return (
                    <div
                      key={c.id}
                      className={`list-row clickable ${isSel ? "selected" : ""}`}
                      onClick={() => setSelected({ kind: "docker", data: c })}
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
                              <button className="icon-btn" title="重启容器" onClick={() => onDockerAction(c.id, "restart")}>
                                <RotateCw size={13} />
                              </button>
                              <button className="icon-btn" style={{ color: "var(--coral)" }} title="停止容器" onClick={() => onDockerAction(c.id, "stop")}>
                                <Square size={12} />
                              </button>
                            </>
                          ) : (
                            <button className="icon-btn" style={{ color: "var(--emerald)" }} title="启动容器" onClick={() => onDockerAction(c.id, "start")}>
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

        {/* AI & MCP Processes Section */}
        {(tab === "all" || tab === "ai") && (
          <div>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, marginBottom: 6, flexWrap: "wrap" }}>
              <span className="group-caption" style={{ paddingBottom: 0 }}>
                AI 后台进程 · {status.audit.ai_processes.length}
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
                <button
                  className="btn danger sm"
                  disabled={orphans.length === 0}
                  onClick={() => onCleanupOrphans(false)}
                >
                  <Trash2 size={12} /> 清理孤儿
                </button>
              </div>
            </div>
            <div className="inset-group">
              {status.audit.ai_processes.length === 0 ? (
                <div className="list-row muted" style={{ justifyContent: "center", padding: 20 }}>
                  当前无活跃 AI / MCP 进程
                </div>
              ) : (
                status.audit.ai_processes.map((p) => {
                  const isSel = selected?.kind === "ai" && selected.data.pid === p.pid;
                  return (
                    <div
                      key={p.pid}
                      className={`list-row clickable ${isSel ? "selected" : ""}`}
                      onClick={() => setSelected({ kind: "ai", data: p })}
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
                          <button
                            className="btn danger sm"
                            onClick={(e) => {
                              e.stopPropagation();
                              onKillPid(p.pid);
                            }}
                          >
                            清理
                          </button>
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
      </div>

      {/* Proxyman-Style Right Inspector Drawer */}
      {selected && (
        <InspectorDrawer
          title={
            selected.kind === "port"
              ? `:${selected.data.port} · ${selected.data.framework}`
              : selected.kind === "docker"
              ? selected.data.name
              : `${selected.data.name} · PID ${selected.data.pid}`
          }
          onClose={() => setSelected(null)}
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
                      {status.installed_apps.map((app) => (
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
              <div style={{ borderTop: "1px solid var(--hairline)", paddingTop: 12, display: "flex", gap: 6 }}>
                <button className="btn sm" onClick={() => onKillPort(selected.data.port, true, false)}>
                  安全演练
                </button>
                <button className="btn danger sm" onClick={() => onKillPort(selected.data.port, false, false)}>
                  优雅终止
                </button>
                <button className="btn danger sm" onClick={() => onKillPort(selected.data.port, false, true)}>
                  强制结束
                </button>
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
              <div style={{ display: "flex", gap: 6, marginTop: 4 }}>
                {selected.data.state === "running" ? (
                  <>
                    <button className="btn sm" onClick={() => onDockerAction(selected.data.id, "restart")}>
                      重启容器
                    </button>
                    <button className="btn danger sm" onClick={() => onDockerAction(selected.data.id, "stop")}>
                      停止容器
                    </button>
                  </>
                ) : (
                  <button className="btn primary sm" onClick={() => onDockerAction(selected.data.id, "start")}>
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
              <div style={{ display: "flex", gap: 6 }}>
                <button
                  className="btn danger sm"
                  title={`向 PID ${selected.data.pid} 发送 SIGTERM`}
                  onClick={() => onKillPid(selected.data.pid)}
                >
                  结束进程
                </button>
                {primaryIde && (
                  <span className="muted" style={{ fontSize: 11, alignSelf: "center" }}>
                    主 IDE: {primaryIde.name}
                  </span>
                )}
              </div>
            </>
          )}
        </InspectorDrawer>
      )}
    </div>
  );
}
