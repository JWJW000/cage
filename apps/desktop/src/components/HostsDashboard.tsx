import {
  FolderOpen,
  KeyRound,
  Pencil,
  Plus,
  Search,
  Server,
  Terminal,
  Trash2,
  Zap,
} from "lucide-react";
import { useMemo, useState } from "react";
import type { HostProfile } from "../types";

interface HostsDashboardProps {
  vaultHosts: HostProfile[];
  sshConfigHosts: HostProfile[];
  connectingId: string | null;
  onQuickConnect: (spec: string) => Promise<void>;
  onConnectHost: (host: HostProfile, openTool?: "sftp") => Promise<void>;
  onOpenLocalShell: () => Promise<void>;
  onNewHost: () => void;
  onEditHost: (host: HostProfile) => void;
  onDeleteHost: (host: HostProfile) => Promise<void>;
}

const COLOR_MAP: Record<string, string> = {
  blue: "#4c8bf5",
  green: "#34c77b",
  amber: "#e6a23c",
  red: "#e55353",
  purple: "#a78bfa",
  cyan: "#38bdf8",
};

function formatRelativeTime(iso?: string | null): string | null {
  if (!iso) return null;
  const diff = Date.now() - new Date(iso).getTime();
  if (diff < 0) return null;
  const mins = Math.floor(diff / 60_000);
  if (mins < 1) return "刚刚";
  if (mins < 60) return `${mins} 分钟前`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours} 小时前`;
  return `${Math.floor(hours / 24)} 天前`;
}

export function HostsDashboard({
  vaultHosts,
  sshConfigHosts,
  connectingId,
  onQuickConnect,
  onConnectHost,
  onOpenLocalShell,
  onNewHost,
  onEditHost,
  onDeleteHost,
}: HostsDashboardProps) {
  const [quickSpec, setQuickSpec] = useState("");
  const [search, setSearch] = useState("");
  const [selectedGroup, setSelectedGroup] = useState("全部");

  const allHosts = useMemo(
    () => [...vaultHosts, ...sshConfigHosts],
    [vaultHosts, sshConfigHosts],
  );

  const groups = useMemo(() => {
    const out = ["全部"];
    if (vaultHosts.length > 0) out.push("已保存");
    if (sshConfigHosts.length > 0) out.push("SSH Config");
    const custom = new Set<string>();
    for (const h of vaultHosts) {
      if (h.group && h.group !== "默认" && h.group !== "SSH Config") {
        custom.add(h.group);
      }
    }
    for (const g of Array.from(custom).sort()) out.push(g);
    return out;
  }, [vaultHosts, sshConfigHosts]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return allHosts.filter((h) => {
      if (selectedGroup === "已保存" && h.source !== "vault") return false;
      if (selectedGroup === "SSH Config" && h.source !== "ssh_config") return false;
      if (
        selectedGroup !== "全部" &&
        selectedGroup !== "已保存" &&
        selectedGroup !== "SSH Config" &&
        h.group !== selectedGroup
      ) {
        return false;
      }
      if (!q) return true;
      return (
        h.name.toLowerCase().includes(q) ||
        h.hostname.toLowerCase().includes(q) ||
        h.username.toLowerCase().includes(q) ||
        h.group.toLowerCase().includes(q)
      );
    });
  }, [allHosts, selectedGroup, search]);

  const submitQuick = () => {
    const trimmed = quickSpec.trim();
    if (!trimmed) return;
    void onQuickConnect(trimmed);
  };

  return (
    <div className="dashboard" data-testid="hosts-dashboard">
      <div className="dashboard-inner">
        <div className="quick-connect-bar">
          <Zap size={15} style={{ color: "var(--accent)", marginLeft: 4, flexShrink: 0 }} />
          <input
            className="quick-connect-input mono"
            data-testid="quick-connect-input"
            value={quickSpec}
            onChange={(e) => setQuickSpec(e.target.value)}
            placeholder="user@host:port 或 ~/.ssh/config 别名，回车直连"
            onKeyDown={(e) => {
              if (e.key === "Enter") submitQuick();
            }}
          />
          <button
            className="btn btn-primary"
            disabled={!quickSpec.trim() || connectingId === "__quick__"}
            onClick={submitQuick}
          >
            {connectingId === "__quick__" ? "连接中…" : "连接"}
          </button>
          <button
            className="btn"
            data-testid="open-local-shell-btn"
            onClick={() => void onOpenLocalShell()}
          >
            <Terminal size={14} />
            新建本地终端
          </button>
          <button className="btn" data-testid="new-host-btn" onClick={onNewHost}>
            <Plus size={14} />
            新建主机
          </button>
        </div>

        <div className="toolbar-row">
          <div className="pill-group">
            {groups.map((g) => (
              <button
                key={g}
                className={`pill${selectedGroup === g ? " active" : ""}`}
                onClick={() => setSelectedGroup(g)}
              >
                {g}
              </button>
            ))}
          </div>

          <div className="search-box">
            <Search size={13} style={{ color: "var(--text-muted)", flexShrink: 0 }} />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="搜索主机、地址或用户名"
            />
          </div>
        </div>

        {filtered.length === 0 ? (
          <div className="empty-state">
            <Server size={28} style={{ color: "var(--text-muted)" }} />
            <div style={{ fontWeight: 600, fontSize: 15 }}>
              {allHosts.length === 0 ? "尚未添加远程主机" : "没有匹配的主机"}
            </div>
            <div style={{ display: "flex", gap: 8 }}>
              <button className="btn btn-primary" onClick={onNewHost}>
                <Plus size={14} />
                新建主机
              </button>
              <button className="btn" onClick={() => void onOpenLocalShell()}>
                <Terminal size={14} />
                新建本地终端
              </button>
            </div>
          </div>
        ) : (
          <div className="host-grid">
            {filtered.map((host) => {
              const isBusy = connectingId === host.id;
              const rel = formatRelativeTime(host.last_connected_at);
              return (
                <div
                  key={host.id}
                  className="host-card"
                  data-testid={`host-card-${host.name}`}
                  onDoubleClick={() => void onConnectHost(host)}
                >
                  <div className="host-card-head">
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div className="host-title-wrap">
                        <span
                          className="host-dot"
                          style={{ background: COLOR_MAP[host.color] ?? COLOR_MAP.blue }}
                        />
                        <span className="host-name">{host.name}</span>
                      </div>
                      <div className="host-meta mono" style={{ marginTop: 3 }}>
                        {host.username}@{host.hostname}
                        {host.port !== 22 ? `:${host.port}` : ""}
                      </div>
                    </div>
                    <span className="badge">
                      {host.source === "ssh_config" ? "SSH Config" : host.group}
                    </span>
                  </div>

                  <div className="host-card-foot">
                    <div className="host-badges">
                      {host.proxy_jump && <span className="badge blue">经 {host.proxy_jump}</span>}
                      {host.has_saved_password && (
                        <span className="badge amber">
                          <KeyRound size={10} />
                          钥匙串
                        </span>
                      )}
                      {rel && <span style={{ fontSize: 11.5, color: "var(--text-muted)" }}>{rel}</span>}
                    </div>

                    <div className="host-actions">
                      <button
                        className="btn btn-primary btn-sm"
                        disabled={isBusy}
                        onClick={() => void onConnectHost(host)}
                      >
                        {isBusy ? "连接中" : "连接"}
                      </button>
                      <button
                        className="btn btn-ghost btn-icon btn-sm"
                        title="打开 SFTP"
                        disabled={isBusy}
                        onClick={() => void onConnectHost(host, "sftp")}
                      >
                        <FolderOpen size={14} />
                      </button>
                      {host.source === "vault" && (
                        <>
                          <button
                            className="btn btn-ghost btn-icon btn-sm"
                            title="编辑"
                            onClick={() => onEditHost(host)}
                          >
                            <Pencil size={13} />
                          </button>
                          <button
                            className="btn btn-ghost btn-icon btn-sm"
                            title="删除"
                            onClick={() => void onDeleteHost(host)}
                          >
                            <Trash2 size={13} />
                          </button>
                        </>
                      )}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
