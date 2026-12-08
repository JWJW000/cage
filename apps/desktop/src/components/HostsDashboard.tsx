import {
  FolderOpen,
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
  red: "#ef5f5f",
  purple: "#a78bfa",
  cyan: "#38bdf8",
};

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

  const navGroups = useMemo(() => {
    const items: Array<{ label: string; count: number }> = [
      { label: "全部", count: allHosts.length },
    ];
    if (vaultHosts.length > 0) {
      items.push({ label: "已保存", count: vaultHosts.length });
    }
    if (sshConfigHosts.length > 0) {
      items.push({ label: "SSH Config", count: sshConfigHosts.length });
    }
    const customCounts = new Map<string, number>();
    for (const h of vaultHosts) {
      if (h.group && h.group !== "默认" && h.group !== "SSH Config") {
        customCounts.set(h.group, (customCounts.get(h.group) ?? 0) + 1);
      }
    }
    for (const g of Array.from(customCounts.keys()).sort()) {
      items.push({ label: g, count: customCounts.get(g) ?? 0 });
    }
    return items;
  }, [allHosts.length, vaultHosts, sshConfigHosts]);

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
        h.username.toLowerCase().includes(q)
      );
    });
  }, [allHosts, selectedGroup, search]);

  const submitQuick = () => {
    const trimmed = quickSpec.trim();
    if (!trimmed) return;
    void onQuickConnect(trimmed);
  };

  return (
    <div className="hosts-layout" data-testid="hosts-dashboard">
      <aside className="hosts-sidebar">
        <nav className="sidebar-nav">
          {navGroups.map((g) => (
            <button
              key={g.label}
              className={`nav-item${selectedGroup === g.label ? " active" : ""}`}
              onClick={() => setSelectedGroup(g.label)}
            >
              <span>{g.label}</span>
              <span className="nav-count mono">{g.count}</span>
            </button>
          ))}
        </nav>

        <div className="sidebar-foot">
          <button
            className="btn btn-primary"
            style={{ width: "100%" }}
            data-testid="new-host-btn"
            onClick={onNewHost}
          >
            <Plus size={14} />
            新建主机
          </button>
          <button
            className="btn"
            style={{ width: "100%" }}
            data-testid="open-local-shell-btn"
            onClick={() => void onOpenLocalShell()}
          >
            <Terminal size={14} />
            本地终端
          </button>
        </div>
      </aside>

      <div className="hosts-main">
        <div className="hosts-main-inner">
          <div className="quick-connect-bar">
            <Zap size={15} style={{ color: "var(--accent)", flexShrink: 0 }} />
            <input
              className="quick-connect-input mono"
              data-testid="quick-connect-input"
              value={quickSpec}
              onChange={(e) => setQuickSpec(e.target.value)}
              placeholder="user@host"
              onKeyDown={(e) => {
                if (e.key === "Enter") submitQuick();
              }}
            />
            <button
              className="btn btn-primary btn-sm"
              disabled={!quickSpec.trim() || connectingId === "__quick__"}
              onClick={submitQuick}
            >
              {connectingId === "__quick__" ? "连接中" : "连接"}
            </button>
          </div>

          <div className="hosts-header-row">
            <span className="section-heading">{selectedGroup}</span>
            <div className="search-box">
              <Search size={14} style={{ color: "var(--text-muted)", flexShrink: 0 }} />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="搜索"
              />
            </div>
          </div>

          {filtered.length === 0 ? (
            <div className="empty-state">
              <Server size={28} style={{ color: "var(--text-muted)" }} />
              <div style={{ fontWeight: 600, fontSize: 15 }}>
                {allHosts.length === 0 ? "暂无主机" : "无匹配主机"}
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                <button className="btn btn-primary" onClick={onNewHost}>
                  <Plus size={14} />
                  新建主机
                </button>
                <button className="btn" onClick={() => void onOpenLocalShell()}>
                  <Terminal size={14} />
                  本地终端
                </button>
              </div>
            </div>
          ) : (
            <div className="host-list">
              {filtered.map((host) => {
                const isBusy = connectingId === host.id;
                return (
                  <div
                    key={host.id}
                    className="host-row"
                    data-testid={`host-card-${host.name}`}
                    onDoubleClick={() => void onConnectHost(host)}
                  >
                    <div className="host-row-left">
                      <span
                        className="host-dot"
                        style={{ background: COLOR_MAP[host.color] ?? COLOR_MAP.blue }}
                      />
                      <span className="host-name">{host.name}</span>
                      <span className="host-endpoint mono">
                        {host.username}@{host.hostname}
                        {host.port !== 22 ? `:${host.port}` : ""}
                      </span>
                    </div>

                    <div className="host-row-right">
                      <div className="host-row-tools">
                        <button
                          className="btn btn-ghost btn-icon btn-sm"
                          title="SFTP"
                          disabled={isBusy}
                          onClick={(e) => {
                            e.stopPropagation();
                            void onConnectHost(host, "sftp");
                          }}
                        >
                          <FolderOpen size={14} />
                        </button>
                        {host.source === "vault" && (
                          <>
                            <button
                              className="btn btn-ghost btn-icon btn-sm"
                              title="编辑"
                              onClick={(e) => {
                                e.stopPropagation();
                                onEditHost(host);
                              }}
                            >
                              <Pencil size={13} />
                            </button>
                            <button
                              className="btn btn-ghost btn-icon btn-sm"
                              title="删除"
                              onClick={(e) => {
                                e.stopPropagation();
                                void onDeleteHost(host);
                              }}
                            >
                              <Trash2 size={13} />
                            </button>
                          </>
                        )}
                      </div>
                      <button
                        className="host-connect-btn"
                        disabled={isBusy}
                        onClick={(e) => {
                          e.stopPropagation();
                          void onConnectHost(host);
                        }}
                      >
                        {isBusy ? "连接中" : "连接"}
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
