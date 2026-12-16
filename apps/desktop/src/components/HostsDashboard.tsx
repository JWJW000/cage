import {
  Copy,
  FileCode2,
  FolderOpen,
  KeyRound,
  Layers,
  Loader2,
  Monitor,
  Pencil,
  Plus,
  Radio,
  Search,
  Server,
  Terminal,
  Trash2,
  UserRound,
} from "lucide-react";
import { Suspense, lazy, memo, useEffect, useMemo, useState } from "react";
import type { DiscoveredPeer, HostProfile, PeerRuntimeStatus } from "../types";
import { ACCENT_COLORS, Button, EmptyState, TextInput } from "./ui";

const PeerDevicesView = lazy(() =>
  import("./peer/PeerDevicesView").then((m) => ({ default: m.PeerDevicesView })),
);

function formatRelativeTime(iso?: string | null): string | null {
  if (!iso) return null;
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return null;
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 60) return "刚刚";
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)} 分钟前`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} 小时前`;
  const days = Math.floor(diffSec / 86400);
  if (days < 30) return `${days} 天前`;
  return `${Math.floor(days / 30)} 个月前`;
}

function hostProto(host: HostProfile): "ssh" | "rdp" | "vnc" | "stream" {
  const p = (host.protocol || "ssh").toLowerCase();
  if (p === "stream") return "stream";
  if (p === "rdp") return "rdp";
  if (p === "vnc") return "vnc";
  return "ssh";
}

function defaultPortForProto(proto: "ssh" | "rdp" | "vnc" | "stream"): number {
  if (proto === "rdp") return 3389;
  if (proto === "vnc") return 5900;
  return 22;
}

function buildCopyCommand(host: HostProfile): string {
  const proto = hostProto(host);
  if (proto === "rdp" || proto === "vnc" || proto === "stream") {
    const auth = host.username ? `${host.username}@` : "";
    const portPart = host.port !== defaultPortForProto(proto) ? `:${host.port}` : "";
    return `${proto}://${auth}${host.hostname}${portPart}`;
  }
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
  activeHostIds?: Set<string>;
  connectingHostIds: Set<string>;
  connectingSftpHostIds?: Set<string>;
  quickConnecting?: boolean;
  openingLocal?: boolean;
  onQuickConnect: (spec: string) => Promise<void>;
  onFocusQuickPending?: () => void;
  onConnectHost: (host: HostProfile, openTool?: "sftp") => Promise<void>;
  onOpenDesktopForHost: (host: HostProfile) => Promise<void>;
  onFocusPendingHost?: (hostId: string) => void;
  onOpenLocalShell: () => Promise<void>;
  onNewHost: (
    defaultTarget: "vault" | "ssh_config",
    defaultProtocol?: "ssh" | "rdp" | "vnc" | "stream",
  ) => void;
  onEditHost: (host: HostProfile) => void;
  onRequestDeleteHost: (host: HostProfile) => void;
  onOpenRawSshConfig: () => void;
  peerStatus: PeerRuntimeStatus | null;
  discoveredPeers: DiscoveredPeer[];
  discoveringPeers: boolean;
  connectingPeerIds: Set<string>;
  onRefreshPeers: () => Promise<void>;
  onTogglePeerHost: (enabled: boolean) => Promise<void>;
  onOpenPeerAccount: () => void;
  onOpenPeerSettings: () => void;
  onDisconnectIncomingPeers: () => Promise<void>;
  onRequestPeerPermissions: () => Promise<void>;
  onSetupLocalSigner: () => Promise<void>;
  onOpenPeerPrivacyPane: (pane: "screen_recording" | "accessibility") => Promise<void>;
  onConnectPeer: (peer: DiscoveredPeer) => Promise<void>;
  onConnectPeerWithPassword: (peer: DiscoveredPeer) => void;
}

export const HostsDashboard = memo(function HostsDashboard({
  vaultHosts,
  sshConfigHosts,
  activeHostIds,
  connectingHostIds,
  connectingSftpHostIds,
  quickConnecting = false,
  openingLocal = false,
  onQuickConnect,
  onFocusQuickPending,
  onConnectHost,
  onOpenDesktopForHost,
  onFocusPendingHost,
  onOpenLocalShell,
  onNewHost,
  onEditHost,
  onRequestDeleteHost,
  onOpenRawSshConfig,
  peerStatus,
  discoveredPeers,
  discoveringPeers,
  connectingPeerIds,
  onRefreshPeers,
  onTogglePeerHost,
  onOpenPeerAccount,
  onOpenPeerSettings,
  onDisconnectIncomingPeers,
  onRequestPeerPermissions,
  onSetupLocalSigner,
  onOpenPeerPrivacyPane,
  onConnectPeer,
  onConnectPeerWithPassword,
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
    const desktopCount = vaultHosts.filter((h) => {
      const p = hostProto(h);
      return p === "rdp" || p === "vnc" || p === "stream";
    }).length;
    const items: Array<{
      label: string;
      count: number;
      kind: "all" | "vault" | "ssh_config" | "desktop" | "peer" | "custom";
    }> = [
      { label: "全部", count: allHosts.length, kind: "all" },
      { label: "已保存", count: vaultHosts.length, kind: "vault" },
      { label: "SSH Config", count: sshConfigHosts.length, kind: "ssh_config" },
      { label: "远程桌面", count: desktopCount, kind: "desktop" },
      { label: "直连设备", count: discoveredPeers.length, kind: "peer" },
    ];
    const customCounts = new Map<string, number>();
    for (const h of vaultHosts) {
      if (
        h.group &&
        h.group !== "默认" &&
        h.group !== "SSH Config" &&
        h.group !== "远程桌面" &&
        h.group !== "直连设备"
      ) {
        customCounts.set(h.group, (customCounts.get(h.group) ?? 0) + 1);
      }
    }
    for (const g of Array.from(customCounts.keys()).sort()) {
      items.push({ label: g, count: customCounts.get(g) ?? 0, kind: "custom" });
    }
    return items;
  }, [allHosts.length, vaultHosts, sshConfigHosts, discoveredPeers.length]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return allHosts.filter((h) => {
      const proto = hostProto(h);
      if (selectedGroup === "已保存" && h.source !== "vault") return false;
      if (selectedGroup === "SSH Config" && h.source !== "ssh_config") return false;
      if (selectedGroup === "远程桌面" && proto !== "rdp" && proto !== "vnc" && proto !== "stream")
        return false;
      if (
        selectedGroup !== "全部" &&
        selectedGroup !== "已保存" &&
        selectedGroup !== "SSH Config" &&
        selectedGroup !== "远程桌面" &&
        h.group !== selectedGroup
      ) {
        return false;
      }
      if (!q) return true;
      return (
        h.name.toLowerCase().includes(q) ||
        h.hostname.toLowerCase().includes(q) ||
        h.username.toLowerCase().includes(q) ||
        proto.includes(q) ||
        h.tags.some((t) => t.toLowerCase().includes(q))
      );
    });
  }, [allHosts, selectedGroup, search]);

  const submitQuick = () => {
    const trimmed = quickSpec.trim();
    if (!trimmed) return;
    void onQuickConnect(trimmed);
  };

  const defaultCreateTarget = selectedGroup === "SSH Config" ? "ssh_config" : "vault";
  const isDesktopGroup = selectedGroup === "远程桌面";
  const isPeerGroup = selectedGroup === "直连设备";

  const trimmedQuick = quickSpec.trim();
  const quickIsPeer =
    trimmedQuick.toLowerCase().startsWith("peer://") ||
    /^\d{3}[\s-]?\d{3}[\s-]?\d{3}$/.test(trimmedQuick);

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
                onClick={() => {
                  setSelectedGroup(g.label);
                  if (g.kind === "peer") {
                    void onRefreshPeers();
                  }
                }}
              >
                <span className="nav-item-label">
                  {g.kind === "ssh_config" ? (
                    <FileCode2 size={13} />
                  ) : g.kind === "desktop" ? (
                    <Monitor size={13} />
                  ) : g.kind === "peer" ? (
                    <Radio size={13} />
                  ) : g.kind === "all" ? (
                    <Layers size={13} />
                  ) : (
                    <Server size={13} />
                  )}
                  <span>{g.label}</span>
                  {g.kind === "peer" && peerStatus?.host_enabled && (
                    <span className="nav-live-dot" />
                  )}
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
            data-testid="sidebar-account-btn"
            onClick={onOpenPeerAccount}
          >
            <span className="nav-item-label">
              <UserRound size={13} />
              <span>{peerStatus?.account_username ?? "登录账号"}</span>
              {peerStatus?.account_username && peerStatus.relay_connected && (
                <span className="nav-live-dot" />
              )}
            </span>
          </button>
          <button
            type="button"
            className="nav-item"
            data-testid="open-local-shell-btn"
            disabled={openingLocal}
            onClick={() => void onOpenLocalShell()}
          >
            <span className="nav-item-label">
              {openingLocal ? <Loader2 size={13} className="ui-spin" /> : <Terminal size={13} />}
              <span>{openingLocal ? "启动中" : "本地终端"}</span>
            </span>
            <span className="kbd-hint mono">⌘T</span>
          </button>
        </div>
      </aside>

      <div className="hosts-main">
        <div className="hosts-main-inner">
          <div className="quick-connect-bar">
            <span className="quick-connect-prefix mono">
              {quickIsPeer
                ? "peer"
                : trimmedQuick.toLowerCase().startsWith("stream://")
                  ? "stream"
                  : trimmedQuick.toLowerCase().startsWith("rdp://")
                    ? "rdp"
                    : trimmedQuick.toLowerCase().startsWith("vnc://")
                      ? "vnc"
                      : "ssh"}
            </span>
            <input
              className="quick-connect-input mono"
              data-testid="quick-connect-input"
              value={quickSpec}
              onChange={(e) => setQuickSpec(e.target.value)}
              placeholder={
                isPeerGroup ? "输入 9 位设备 ID" : "user@host · rdp:// · vnc:// · 9 位设备 ID"
              }
              onKeyDown={(e) => {
                if (e.key === "Enter") submitQuick();
              }}
            />
            {!quickSpec.trim() && <span className="kbd-hint mono">⌘K</span>}
            <Button
              variant={quickConnecting || quickSpec.trim() ? "primary" : "ghost"}
              size="sm"
              disabled={!quickSpec.trim() && !quickConnecting}
              aria-busy={quickConnecting}
              onClick={() => {
                if (quickConnecting && onFocusQuickPending) {
                  onFocusQuickPending();
                } else {
                  submitQuick();
                }
              }}
            >
              {quickConnecting ? (
                <>
                  <Loader2 size={13} className="ui-spin" />
                  连接中
                </>
              ) : (
                "连接"
              )}
            </Button>
          </div>

          {isPeerGroup ? (
            <Suspense fallback={null}>
              <PeerDevicesView
                status={peerStatus}
                peers={discoveredPeers}
                discovering={discoveringPeers}
                connectingDeviceIds={connectingPeerIds}
                onRefresh={onRefreshPeers}
                onToggleHost={onTogglePeerHost}
                onOpenAccount={onOpenPeerAccount}
                onOpenSettings={onOpenPeerSettings}
                onDisconnectIncoming={onDisconnectIncomingPeers}
                onRequestPermissions={onRequestPeerPermissions}
                onSetupLocalSigner={onSetupLocalSigner}
                onOpenPrivacyPane={onOpenPeerPrivacyPane}
                onConnectPeer={onConnectPeer}
                onConnectPeerWithPassword={onConnectPeerWithPassword}
              />
            </Suspense>
          ) : (
            <>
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
              {!isDesktopGroup && (
                <Button
                  variant="secondary"
                  size="sm"
                  data-testid="new-desktop-btn"
                  onClick={() => onNewHost("vault", "rdp")}
                >
                  <Monitor size={13} />
                  远程桌面
                </Button>
              )}
              <Button
                variant="primary"
                size="sm"
                data-testid="new-host-btn"
                onClick={() => onNewHost(defaultCreateTarget, isDesktopGroup ? "rdp" : "ssh")}
              >
                <Plus size={13} />
                {isDesktopGroup ? "新建桌面" : "新建主机"}
              </Button>
            </div>
          </div>

          {filtered.length === 0 ? (
            <EmptyState
              icon={isDesktopGroup ? <Monitor size={28} /> : <Server size={28} />}
              title={
                isDesktopGroup
                  ? "暂无远程桌面"
                  : allHosts.length === 0
                    ? "暂无主机"
                    : "无匹配主机"
              }
              actions={
                isDesktopGroup ? (
                  <Button variant="primary" onClick={() => onNewHost("vault", "rdp")}>
                    <Monitor size={14} />
                    新建桌面
                  </Button>
                ) : (
                  <>
                    <Button variant="primary" onClick={() => onNewHost(defaultCreateTarget, "ssh")}>
                      <Plus size={14} />
                      新建主机
                    </Button>
                    <Button variant="secondary" onClick={() => void onOpenLocalShell()}>
                      <Terminal size={14} />
                      本地终端
                    </Button>
                  </>
                )
              }
            />
          ) : (
            <div className="host-list">
              {filtered.map((host) => {
                const proto = hostProto(host);
                const isDesktop = proto === "rdp" || proto === "vnc" || proto === "stream";
                const defPort = defaultPortForProto(proto);
                const isBusy = connectingHostIds.has(host.id);
                const isSftpBusy = Boolean(connectingSftpHostIds?.has(host.id));
                const accentHex = ACCENT_COLORS[host.color] ?? ACCENT_COLORS.blue;
                const isLive = Boolean(activeHostIds?.has(host.id));
                const relTime = formatRelativeTime(host.last_connected_at);
                return (
                  <div
                    key={host.id}
                    className={`host-row${isBusy ? " is-connecting" : ""}`}
                    data-testid={`host-card-${host.name}`}
                    onClick={() => {
                      if (isBusy) onFocusPendingHost?.(host.id);
                    }}
                    onDoubleClick={() => {
                      if (isBusy) onFocusPendingHost?.(host.id);
                      else void onConnectHost(host);
                    }}
                    onContextMenu={(e) => {
                      e.preventDefault();
                      const menuW = 176;
                      const menuH = 190;
                      const x = Math.max(8, Math.min(e.clientX, window.innerWidth - menuW - 8));
                      const y = Math.max(8, Math.min(e.clientY, window.innerHeight - menuH - 8));
                      setCtxMenu({ x, y, host });
                    }}
                  >
                    <div className="host-identity">
                      <span
                        className="host-avatar"
                        style={{
                          color: accentHex,
                          background: `color-mix(in srgb, ${accentHex} 14%, transparent)`,
                          borderColor: `color-mix(in srgb, ${accentHex} 26%, transparent)`,
                        }}
                      >
                        {isDesktop ? (
                          <Monitor size={13} />
                        ) : host.source === "ssh_config" ? (
                          <FileCode2 size={13} />
                        ) : (
                          <Server size={13} />
                        )}
                        {isLive && <span className="host-live-dot" />}
                      </span>

                      <div className="host-title-stack">
                        <div className="host-name-line">
                          <span
                            className="host-name"
                            title={
                              host.source === "ssh_config" && host.tags.length > 0
                                ? `别名: ${host.tags.join(", ")}`
                                : undefined
                            }
                          >
                            {host.name}
                          </span>
                          {isDesktop && (
                            <span className={`host-proto-pill mono is-${proto}`}>
                              {proto === "stream" ? "视频流" : proto.toUpperCase()}
                            </span>
                          )}
                          {host.proxy_jump && (
                            <span className="host-meta-pill mono" title={`跳板机 ${host.proxy_jump}`}>
                              ↳ {host.proxy_jump}
                            </span>
                          )}
                          {!isDesktop && host.forward_agent && (
                            <span className="host-meta-pill" title="已启用 Agent 转发">
                              <KeyRound size={10} />
                            </span>
                          )}
                          {selectedGroup === "全部" && host.source === "ssh_config" && (
                            <span className="host-meta-pill">SSH Config</span>
                          )}
                        </div>
                        <div className="host-endpoint mono">
                          <span>
                            {host.username ? `${host.username}@` : ""}
                            {host.hostname}
                            {host.port !== defPort ? `:${host.port}` : ""}
                          </span>
                          {relTime && <span className="host-rel-time"> · {relTime}</span>}
                        </div>
                      </div>
                    </div>

                    <div className="host-row-right">
                      <div className="host-row-tools">
                        {!isDesktop && (
                          <>
                            <Button
                              variant="ghost"
                              size="icon"
                              title="远程桌面"
                              data-testid={`desktop-host-${host.name}`}
                              onClick={(e) => {
                                e.stopPropagation();
                                void onOpenDesktopForHost(host);
                              }}
                            >
                              <Monitor size={14} />
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon"
                              title="SFTP"
                              aria-busy={isSftpBusy}
                              onClick={(e) => {
                                e.stopPropagation();
                                if (isBusy) onFocusPendingHost?.(host.id);
                                else void onConnectHost(host, "sftp");
                              }}
                            >
                              {isSftpBusy ? (
                                <Loader2 size={14} className="ui-spin" />
                              ) : (
                                <FolderOpen size={14} />
                              )}
                            </Button>
                          </>
                        )}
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
                        variant="ghost"
                        size="sm"
                        className={`host-connect-btn${isBusy ? " is-connecting" : ""}`}
                        aria-busy={isBusy}
                        onClick={(e) => {
                          e.stopPropagation();
                          if (isBusy) onFocusPendingHost?.(host.id);
                          else void onConnectHost(host);
                        }}
                      >
                        {isBusy ? (
                          <>
                            <Loader2 size={13} className="ui-spin" />
                            连接中
                          </>
                        ) : (
                          "连接"
                        )}
                      </Button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
            </>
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
              {hostProto(ctxMenu.host) === "ssh" ? <Terminal size={13} /> : <Monitor size={13} />}
              <span>连接</span>
            </span>
          </button>
          {hostProto(ctxMenu.host) === "ssh" && (
            <>
              <button
                type="button"
                className="ctx-menu-item"
                onClick={() => {
                  const target = ctxMenu.host;
                  setCtxMenu(null);
                  void onOpenDesktopForHost(target);
                }}
              >
                <span className="ctx-menu-label">
                  <Monitor size={13} />
                  <span>远程桌面</span>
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
            </>
          )}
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
              const cmd = buildCopyCommand(ctxMenu.host);
              setCtxMenu(null);
              void navigator.clipboard?.writeText(cmd).catch(() => {});
            }}
          >
            <span className="ctx-menu-label">
              <Copy size={13} />
              <span>{hostProto(ctxMenu.host) === "ssh" ? "拷贝 SSH 命令" : "拷贝连接地址"}</span>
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
});
