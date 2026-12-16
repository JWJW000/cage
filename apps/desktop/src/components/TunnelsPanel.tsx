import { ExternalLink, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { deleteTunnel, openLocalUrl, startTunnel, stopTunnel, upsertTunnel } from "../api";
import { parseIpcError, type ActiveTunnelInfo, type TunnelSpec } from "../types";
import { Badge, Button, DrawerShell, Field, SegmentedControl, Switch, TextInput } from "./ui";

interface TunnelsPanelProps {
  sessionId: string;
  hostId?: string | null;
  savedTunnels: TunnelSpec[];
  activeTunnels: ActiveTunnelInfo[];
  width?: number;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
  onClose: () => void;
}

export function TunnelsPanel({
  sessionId,
  hostId,
  savedTunnels,
  activeTunnels,
  width,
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
      onNotify("无效端口", true);
      return;
    }
    if (kind !== "dynamic" && (Number.isNaN(tp) || tp < 1 || tp > 65535)) {
      onNotify("无效目标端口", true);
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
    } catch (err) {
      onNotify(parseIpcError(err).message, true);
    }
  };

  const handleToggle = async (spec: TunnelSpec) => {
    setBusyId(spec.id);
    try {
      if (activeById.has(spec.id)) await stopTunnel(spec.id);
      else await startTunnel(sessionId, spec);
      await onRefresh();
    } catch (err) {
      onNotify(parseIpcError(err).message, true);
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
      onNotify(parseIpcError(err).message, true);
    }
  };

  const kindLabel = (k: string) => (k === "local" ? "-L" : k === "remote" ? "-R" : "-D");

  const formatBytes = (bytes: number): string => {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  };

  const formatTunnelMetrics = (active: ActiveTunnelInfo): string => {
    const parts: string[] = [];
    parts.push(`${active.active_connections} 连接`);
    if (active.bytes_up > 0 || active.bytes_down > 0) {
      parts.push(`↑${formatBytes(active.bytes_up)}`);
      parts.push(`↓${formatBytes(active.bytes_down)}`);
    }
    return parts.join(" · ");
  };

  return (
    <DrawerShell
      title="端口转发"
      testId="tunnels-drawer"
      width={width}
      onClose={onClose}
      actions={
        <Button variant="secondary" size="sm" onClick={() => setCreating((v) => !v)}>
          <Plus size={12} />
          新建
        </Button>
      }
    >
      {creating && (
        <div className="item-card" style={{ marginBottom: 12 }}>
          <SegmentedControl
            fullWidth
            value={kind}
            onChange={setKind}
            options={[
              { value: "local", label: "本地 -L" },
              { value: "remote", label: "远端 -R" },
              { value: "dynamic", label: "SOCKS5 -D" },
            ]}
          />
          <div className="form-grid">
            <Field label="名称" full>
              <TextInput value={name} onChange={(e) => setName(e.target.value)} />
            </Field>
            <Field label="监听端口" full={kind === "dynamic"}>
              <TextInput mono value={bindPort} onChange={(e) => setBindPort(e.target.value)} />
            </Field>
            {kind !== "dynamic" && (
              <>
                <Field label="目标端口">
                  <TextInput mono value={targetPort} onChange={(e) => setTargetPort(e.target.value)} />
                </Field>
                <Field label="目标地址" full>
                  <TextInput mono value={targetHost} onChange={(e) => setTargetHost(e.target.value)} />
                </Field>
              </>
            )}
          </div>
          <div className="switch-row">
            <span>自动开启</span>
            <Switch checked={autoStart} onChange={setAutoStart} ariaLabel="自动开启" />
          </div>
          <div style={{ display: "flex", justifyContent: "flex-end", gap: 6 }}>
            <Button variant="secondary" size="sm" onClick={() => setCreating(false)}>
              取消
            </Button>
            <Button variant="primary" size="sm" onClick={() => void handleCreate()}>
              启动
            </Button>
          </div>
        </div>
      )}

      {sessionTunnels.length === 0 && adHocActive.length === 0 ? (
        <div style={{ padding: 24, textAlign: "center", color: "var(--text-muted)" }}>
          暂无隧道
        </div>
      ) : (
        <>
          {sessionTunnels.map((spec) => {
            const active = activeById.get(spec.id);
            const isRunning = Boolean(active);
            return (
              <div
                key={spec.id}
                className={`item-card${isRunning ? " is-running" : ""}`}
                data-testid={`tunnel-card-${spec.id}`}
              >
                <div className="item-card-row">
                  <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                    <Badge mono tone={isRunning ? "success" : "neutral"}>
                      {kindLabel(spec.kind)}
                    </Badge>
                    <span style={{ fontWeight: 500, overflow: "hidden", textOverflow: "ellipsis" }}>
                      {spec.name}
                    </span>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: 5 }}>
                    <Button
                      variant="ghost"
                      size="icon"
                      className="card-hover-action"
                      title="删除"
                      onClick={() => void handleDelete(spec)}
                    >
                      <Trash2 size={13} />
                    </Button>
                    <Switch
                      checked={isRunning}
                      disabled={busyId === spec.id}
                      onChange={() => void handleToggle(spec)}
                      ariaLabel={spec.name}
                    />
                  </div>
                </div>
                <div className="item-card-row">
                  <span
                    className="mono"
                    style={{
                      fontSize: 12.5,
                      color: "var(--text-secondary)",
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                      minWidth: 0,
                    }}
                  >
                    {spec.kind === "dynamic"
                      ? `socks5://${spec.bind_host}:${active?.bind_port ?? spec.bind_port}`
                      : `:${active?.bind_port ?? spec.bind_port} → ${spec.target_host}:${spec.target_port}`}
                  </span>
                  {active && spec.kind === "local" && (
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => void openLocalUrl(active.bind_port)}
                    >
                      <ExternalLink size={12} />
                      打开
                    </Button>
                  )}
                </div>
                {active && (
                  <div className="tunnel-metrics mono" data-testid={`tunnel-metrics-${spec.id}`}>
                    {formatTunnelMetrics(active)}
                  </div>
                )}
              </div>
            );
          })}
          {adHocActive.map((active) => (
            <div key={active.tunnel_id} className="item-card">
              <div className="item-card-row">
                <Badge mono tone="success">
                  {kindLabel(active.kind)}
                </Badge>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() =>
                    void stopTunnel(active.tunnel_id)
                      .then(onRefresh)
                      .catch((err) => onNotify(parseIpcError(err).message, true))
                  }
                >
                  停止
                </Button>
              </div>
              <div className="mono" style={{ fontSize: 13, color: "var(--text-secondary)" }}>
                :{active.bind_port} → {active.target_host}:{active.target_port}
              </div>
              <div className="tunnel-metrics mono">{formatTunnelMetrics(active)}</div>
            </div>
          ))}
        </>
      )}
    </DrawerShell>
  );
}
