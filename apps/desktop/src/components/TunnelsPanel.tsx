import { ExternalLink, Plus, Trash2, X } from "lucide-react";
import { useState } from "react";
import { deleteTunnel, openLocalUrl, startTunnel, stopTunnel, upsertTunnel } from "../api";
import type { ActiveTunnelInfo, TunnelSpec } from "../types";

interface TunnelsPanelProps {
  sessionId: string;
  hostId?: string | null;
  savedTunnels: TunnelSpec[];
  activeTunnels: ActiveTunnelInfo[];
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
  onClose: () => void;
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

export function TunnelsPanel({
  sessionId,
  hostId,
  savedTunnels,
  activeTunnels,
  onRefresh,
  onNotify,
  onClose,
}: TunnelsPanelProps) {
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState("");
  const [kind, setKind] = useState<"local" | "remote" | "dynamic">("local");
  const [bindPort, setBindPort] = useState("15432");
  const [targetHost, setTargetHost] = useState("127.0.0.1");
  const [targetPort, setTargetPort] = useState("5432");
  const [autoStart, setAutoStart] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);

  const sessionTunnels = savedTunnels.filter((t) => !hostId || !t.host_id || t.host_id === hostId);
  const activeById = new Map(activeTunnels.map((a) => [a.tunnel_id, a]));
  const adHocActive = activeTunnels.filter(
    (a) => a.session_id === sessionId && !sessionTunnels.some((s) => s.id === a.tunnel_id),
  );

  const handleCreate = async () => {
    const bp = Number.parseInt(bindPort, 10);
    const tp = kind === "dynamic" ? 0 : Number.parseInt(targetPort, 10);
    if (Number.isNaN(bp) || bp < 1 || bp > 65535) {
      onNotify("本地端口范围需在 1–65535", true);
      return;
    }
    if (kind !== "dynamic" && (Number.isNaN(tp) || tp < 1 || tp > 65535)) {
      onNotify("目标端口范围需在 1–65535", true);
      return;
    }
    const spec: TunnelSpec = {
      id: `tun-${Date.now()}`,
      name: name.trim() || (kind === "dynamic" ? `SOCKS5 :${bp}` : `:${bp} → ${targetHost}:${tp}`),
      host_id: hostId || "",
      kind,
      bind_host: "127.0.0.1",
      bind_port: bp,
      target_host: kind === "dynamic" ? "" : targetHost.trim() || "127.0.0.1",
      target_port: tp,
      auto_start: autoStart,
    };
    try {
      const saved = await upsertTunnel(spec);
      await startTunnel(sessionId, saved);
      setCreating(false);
      setName("");
      await onRefresh();
      onNotify(`已启动 ${saved.name}`);
    } catch (err) {
      onNotify(String(err), true);
    }
  };

  const handleToggle = async (spec: TunnelSpec) => {
    setBusyId(spec.id);
    try {
      if (activeById.has(spec.id)) {
        await stopTunnel(spec.id);
        onNotify(`已停止 ${spec.name}`);
      } else {
        await startTunnel(sessionId, spec);
        onNotify(`已启动 ${spec.name}`);
      }
      await onRefresh();
    } catch (err) {
      onNotify(String(err), true);
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (spec: TunnelSpec) => {
    try {
      if (activeById.has(spec.id)) await stopTunnel(spec.id);
      await deleteTunnel(spec.id);
      await onRefresh();
    } catch (err) {
      onNotify(String(err), true);
    }
  };

  const kindLabel = (k: string) =>
    k === "local" ? "-L 本地" : k === "remote" ? "-R 远端" : "-D SOCKS5";

  return (
    <aside className="tool-drawer" data-testid="tunnels-drawer">
      <div className="drawer-header">
        <span className="drawer-title">
          端口转发 · {activeTunnels.filter((a) => a.session_id === sessionId).length} 运行中
        </span>
        <div style={{ display: "flex", gap: 4 }}>
          <button
            className="btn btn-primary btn-sm"
            onClick={() => setCreating((v) => !v)}
          >
            <Plus size={13} />
            新建隧道
          </button>
          <button className="btn btn-ghost btn-icon btn-sm" title="关闭" onClick={onClose}>
            <X size={14} />
          </button>
        </div>
      </div>

      <div className="drawer-scroll">
        {creating && (
          <div className="item-card" style={{ marginBottom: 12 }}>
            <div className="form-grid">
              <div className="field full">
                <label>名称</label>
                <input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="PostgreSQL 主库"
                />
              </div>
              <div className="field">
                <label>转发方向</label>
                <select
                  value={kind}
                  onChange={(e) => setKind(e.target.value as "local" | "remote" | "dynamic")}
                >
                  <option value="local">本地转发 -L</option>
                  <option value="remote">远端转发 -R</option>
                  <option value="dynamic">SOCKS5 -D</option>
                </select>
              </div>
              <div className="field">
                <label>监听端口</label>
                <input
                  className="mono"
                  value={bindPort}
                  onChange={(e) => setBindPort(e.target.value)}
                />
              </div>
              {kind !== "dynamic" && (
                <>
                  <div className="field">
                    <label>目标地址</label>
                    <input
                      className="mono"
                      value={targetHost}
                      onChange={(e) => setTargetHost(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label>目标端口</label>
                    <input
                      className="mono"
                      value={targetPort}
                      onChange={(e) => setTargetPort(e.target.value)}
                    />
                  </div>
                </>
              )}
            </div>
            <div className="switch-row">
              <span style={{ color: "var(--text-secondary)", fontSize: 12 }}>连接后自动开启</span>
              <button
                type="button"
                className={`toggle${autoStart ? " on" : ""}`}
                onClick={() => setAutoStart((v) => !v)}
              />
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 6 }}>
              <button className="btn btn-sm" onClick={() => setCreating(false)}>
                取消
              </button>
              <button className="btn btn-primary btn-sm" onClick={() => void handleCreate()}>
                保存并启动
              </button>
            </div>
          </div>
        )}

        {sessionTunnels.length === 0 && adHocActive.length === 0 ? (
          <div style={{ padding: 24, textAlign: "center", color: "var(--text-muted)" }}>
            暂无端口转发规则
          </div>
        ) : (
          <>
            {sessionTunnels.map((spec) => {
              const active = activeById.get(spec.id);
              const isRunning = Boolean(active);
              return (
                <div key={spec.id} className="item-card" data-testid={`tunnel-card-${spec.id}`}>
                  <div className="item-card-row">
                    <div style={{ display: "flex", alignItems: "center", gap: 7, minWidth: 0 }}>
                      <span className={`badge ${isRunning ? "green" : ""}`}>
                        {kindLabel(spec.kind)}
                      </span>
                      <span style={{ fontWeight: 600, overflow: "hidden", textOverflow: "ellipsis" }}>
                        {spec.name}
                      </span>
                    </div>
                    <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                      <button
                        type="button"
                        disabled={busyId === spec.id}
                        className={`toggle${isRunning ? " on" : ""}`}
                        onClick={() => void handleToggle(spec)}
                      />
                      <button
                        className="btn btn-ghost btn-icon btn-sm"
                        title="删除"
                        onClick={() => void handleDelete(spec)}
                      >
                        <Trash2 size={13} />
                      </button>
                    </div>
                  </div>
                  <div className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                    {spec.kind === "dynamic"
                      ? `socks5://${spec.bind_host}:${active?.bind_port ?? spec.bind_port}`
                      : `${spec.bind_host}:${active?.bind_port ?? spec.bind_port} → ${spec.target_host}:${spec.target_port}`}
                  </div>
                  {active && (
                    <div className="item-card-row" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                      <span className="mono">
                        {active.active_connections} 连接 · ↑ {formatBytes(active.bytes_up)} · ↓{" "}
                        {formatBytes(active.bytes_down)}
                      </span>
                      {spec.kind === "local" && (
                        <button
                          className="btn btn-ghost btn-sm"
                          onClick={() => void openLocalUrl(active.bind_port)}
                        >
                          <ExternalLink size={12} />
                          打开
                        </button>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
            {adHocActive.map((active) => (
              <div key={active.tunnel_id} className="item-card">
                <div className="item-card-row">
                  <span className="badge green">{kindLabel(active.kind)}</span>
                  <button
                    className="btn btn-sm"
                    onClick={() => void stopTunnel(active.tunnel_id).then(onRefresh)}
                  >
                    停止
                  </button>
                </div>
                <div className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                  {active.bind_host}:{active.bind_port} → {active.target_host}:{active.target_port}
                </div>
              </div>
            ))}
          </>
        )}
      </div>
    </aside>
  );
}
