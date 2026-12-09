import {
  Copy,
  FileCode2,
  FolderOpen,
  Layers,
  Pencil,
  Plus,
  Search,
  Server,
  Terminal,
  Trash2,
  Zap,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import type { HostProfile } from "../types";
import { ACCENT_COLORS, Button, EmptyState, TextInput } from "./ui";

function buildSshCommand(host: HostProfile): string {
  const parts = ["ssh"];
  if (host.forward_agent) parts.push("-A");
  if (host.port && host.port !== 22) parts.push("-p", String(host.port));
  if (host.proxy_jump) parts.push("-J", host.proxy_jump);
  if (host.identity_file) parts.push("-i", host.identity_file);
  parts.push(`${host.username}@${host.hostname}`);
  return parts.join(" ");
}

interface HostsDashboardProps {
  vaultHosts: HostProfile[];
  sshConfigHosts: HostProfile[];
  connectingId: string | null;
  onQuickConnect: (spec: string) => Promise<void>;
  onConnectHost: (host: HostProfile, openTool?: "sftp") => Promise<void>;
  onOpenLocalShell: () => Promise<void>;
  onNewHost: (defaultTarget: "vault" | "ssh_config") => void;
  onEditHost: (host: HostProfile) => void;
  onRequestDeleteHost: (host: HostProfile) => void;
  onOpenRawSshConfig: () => void;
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
  onRequestDeleteHost,
  onOpenRawSshConfig,
}: HostsDashboardProps) {
  const [quickSpec, setQuickSpec] = useState("");
  const [search, setSearch] = useState("");
  const [selectedGroup, setSelectedGroup] = useState("全部");
  const [ctxMenu, setCtxMenu] = useState<{ x: number; y: number; host: HostProfile } | null>(null);

  useEffect(() => {
    if (!ctxMenu) return;
    const dismiss = () => setCtxMenu(null);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        setCtxMenu(null);
      }
    };
    window.addEventListener("mousedown", dismiss);
    window.addEventListener("keydown", onKey, true);
    return () => {
      window.removeEventListener("mousedown", dismiss);
      window.removeEventListener("keydown", onKey, true);
    };
  }, [ctxMenu]);

  const allHosts = useMemo(
    () => [...vaultHosts, ...sshConfigHosts],
    [vaultHosts, sshConfigHosts],
  );

  const navGroups = useMemo(() => {
    const items: Array<{ label: string; count: number; kind: "all" | "vault" | "ssh_config" | "custom" }> = [
      { label: "全部", count: allHosts.length, kind: "all" },
      { label: "已保存", count: vaultHosts.length, kind: "vault" },
      { label: "SSH Config", count: sshConfigHosts.length, kind: "ssh_config" },
    ];
    const customCounts = new Map<string, number>();
    for (const h of vaultHosts) {
      if (h.group && h.group !== "默认" && h.group !== "SSH Config") {
        customCounts.set(h.group, (customCounts.get(h.group) ?? 0) + 1);
      }
    }
    for (const g of Array.from(customCounts.keys()).sort()) {
      items.push({ label: g, count: customCounts.get(g) ?? 0, kind: "custom" });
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

  const defaultCreateTarget = selectedGroup === "SSH Config" ? "ssh_config" : "vault";

  return (
    <div className="hosts-layout" data-testid="hosts-dashboard">
      <aside className="hosts-sidebar">
        <nav className="sidebar-nav">
          {navGroups.map((g, idx) => (
            <div key={g.label}>
              {g.kind === "custom" && navGroups[idx - 1]?.kind !== "custom" && (
                <div className="sidebar-divider" />
              )}
              <button
                type="button"
                data-testid={`sidebar-group-${g.label}`}
                className={`nav-item${selectedGroup === g.label ? " active" : ""}`}
                style={{ width: "100%" }}
                onClick={() => setSelectedGroup(g.label)}
              >
                <span className="nav-item-label">
                  {g.kind === "ssh_config" ? (
                    <FileCode2 size={13} />
                  ) : g.kind === "all" ? (
                    <Layers size={13} />
                  ) : (
                    <Server size={13} />
                  )}
                  <span>{g.label}</span>
                </span>
                <span className="nav-count mono">{g.count}</span>
              </button>
            </div>
          ))}
        </nav>

        <div className="sidebar-foot">
          <button
            type="button"
            className="nav-item"
            data-testid="open-local-shell-btn"
            onClick={() => void onOpenLocalShell()}
          >
            <span className="nav-item-label">
              <Terminal size={13} />
              <span>本地终端</span>
            </span>
            <span className="kbd-hint mono">⌘T</span>
          </button>
        </div>
      </aside>

      <div className="hosts-main">
        <div className="hosts-main-inner">
          <div className="quick-connect-bar">
            <Zap size={14} style={{ color: "var(--text-muted)", flexShrink: 0 }} />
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
            <Button
              variant={quickSpec.trim() ? "primary" : "secondary"}
              size="sm"
              disabled={!quickSpec.trim() || connectingId === "__quick__"}
              onClick={submitQuick}
            >
              {connectingId === "__quick__" ? "连接中" : "连接"}
            </Button>
          </div>

          <div className="hosts-header-row">
            <span className="section-heading">{selectedGroup}</span>
            <div className="hosts-header-right">
              <TextInput
                leadingIcon={<Search size={13} />}
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="搜索"
                style={{ width: 196 }}
              />
              {selectedGroup === "SSH Config" && (
                <Button
                  variant="secondary"
                  size="sm"
                  data-testid="edit-raw-ssh-config-btn"
                  onClick={onOpenRawSshConfig}
                >
                  <FileCode2 size={13} />
                  编辑源码
                </Button>
              )}
              <Button
                variant="primary"
                size="sm"
                data-testid="new-host-btn"
                onClick={() => onNewHost(defaultCreateTarget)}
              >
                <Plus size={13} />
                新建主机
              </Button>
            </div>
          </div>

          {filtered.length === 0 ? (
            <EmptyState
              icon={<Server size={28} />}
              title={allHosts.length === 0 ? "暂无主机" : "无匹配主机"}
              actions={
                <>
                  <Button variant="primary" onClick={() => onNewHost(defaultCreateTarget)}>
                    <Plus size={14} />
                    新建主机
                  </Button>
                  <Button variant="secondary" onClick={() => void onOpenLocalShell()}>
                    <Terminal size={14} />
                    本地终端
                  </Button>
                </>
              }
            />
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
                    onContextMenu={(e) => {
                      e.preventDefault();
                      const menuW = 176;
                      const menuH = 190;
                      const x = Math.max(8, Math.min(e.clientX, window.innerWidth - menuW - 8));
                      const y = Math.max(8, Math.min(e.clientY, window.innerHeight - menuH - 8));
                      setCtxMenu({ x, y, host });
                    }}
                  >
                    <div className="host-name-cell">
                      <span
                        className="host-dot"
                        style={{ background: ACCENT_COLORS[host.color] ?? ACCENT_COLORS.blue }}
                      />
                      <span className="host-name">{host.name}</span>
                    </div>

                    <div className="host-endpoint mono">
                      {host.username}@{host.hostname}
                      {host.port !== 22 ? `:${host.port}` : ""}
                    </div>

                    <div className="host-row-right">
                      <div className="host-row-tools">
                        <Button
                          variant="ghost"
                          size="icon"
                          title="SFTP"
                          disabled={isBusy}
                          onClick={(e) => {
                            e.stopPropagation();
                            void onConnectHost(host, "sftp");
                          }}
                        >
                          <FolderOpen size={14} />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          title="编辑"
                          data-testid={`edit-host-${host.name}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            onEditHost(host);
                          }}
                        >
                          <Pencil size={13} />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          title="删除"
                          data-testid={`delete-host-${host.name}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            onRequestDeleteHost(host);
                          }}
                        >
                          <Trash2 size={13} />
                        </Button>
                      </div>
                      <Button
                        variant="secondary"
                        size="sm"
                        className="host-connect-btn"
                        disabled={isBusy}
                        onClick={(e) => {
                          e.stopPropagation();
                          void onConnectHost(host);
                        }}
                      >
                        {isBusy ? "连接中" : "连接"}
                      </Button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {ctxMenu && (
        <div
          className="ctx-menu"
          data-testid="host-context-menu"
          style={{ left: ctxMenu.x, top: ctxMenu.y }}
          onMouseDown={(e) => e.stopPropagation()}
        >
          <button
            type="button"
            className="ctx-menu-item"
            onClick={() => {
              const target = ctxMenu.host;
              setCtxMenu(null);
              void onConnectHost(target);
            }}
          >
            <span className="ctx-menu-label">
              <Terminal size={13} />
              <span>连接</span>
            </span>
          </button>
          <button
            type="button"
            className="ctx-menu-item"
            onClick={() => {
              const target = ctxMenu.host;
              setCtxMenu(null);
              void onConnectHost(target, "sftp");
            }}
          >
            <span className="ctx-menu-label">
              <FolderOpen size={13} />
              <span>打开 SFTP</span>
            </span>
          </button>
          <div className="ctx-menu-sep" />
          <button
            type="button"
            className="ctx-menu-item"
            onClick={() => {
              const target = ctxMenu.host;
              setCtxMenu(null);
              onEditHost(target);
            }}
          >
            <span className="ctx-menu-label">
              <Pencil size={13} />
              <span>编辑</span>
            </span>
          </button>
          <button
            type="button"
            className="ctx-menu-item"
            onClick={() => {
              const cmd = buildSshCommand(ctxMenu.host);
              setCtxMenu(null);
              void navigator.clipboard?.writeText(cmd).catch(() => {});
            }}
          >
            <span className="ctx-menu-label">
              <Copy size={13} />
              <span>拷贝 SSH 命令</span>
            </span>
          </button>
          <div className="ctx-menu-sep" />
          <button
            type="button"
            className="ctx-menu-item danger"
            onClick={() => {
              const target = ctxMenu.host;
              setCtxMenu(null);
              onRequestDeleteHost(target);
            }}
          >
            <span className="ctx-menu-label">
              <Trash2 size={13} />
              <span>删除</span>
            </span>
          </button>
        </div>
      )}
    </div>
  );
}
