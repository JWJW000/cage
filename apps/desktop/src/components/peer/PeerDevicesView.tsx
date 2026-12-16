import {
  Check,
  Copy,
  KeyRound,
  Laptop,
  Loader2,
  PowerOff,
  Radio,
  RefreshCw,
  Settings2,
  ShieldCheck,
  UserRound,
} from "lucide-react";
import { useState } from "react";
import type { DiscoveredPeer, PeerRuntimeStatus } from "../../types";
import { Button, EmptyState, Switch } from "../ui";
import { formatPeerId } from "./formatPeerId";

export function PeerDevicesView({
  status,
  peers,
  discovering,
  connectingDeviceIds,
  onRefresh,
  onToggleHost,
  onOpenAccount,
  onOpenSettings,
  onDisconnectIncoming,
  onRequestPermissions,
  onSetupLocalSigner,
  onOpenPrivacyPane,
  onConnectPeer,
  onConnectPeerWithPassword,
}: {
  status: PeerRuntimeStatus | null;
  peers: DiscoveredPeer[];
  discovering: boolean;
  connectingDeviceIds: Set<string>;
  onRefresh: () => Promise<void>;
  onToggleHost: (enabled: boolean) => Promise<void>;
  onOpenAccount: () => void;
  onOpenSettings: () => void;
  onDisconnectIncoming: () => Promise<void>;
  onRequestPermissions: () => Promise<void>;
  onSetupLocalSigner: () => Promise<void>;
  onOpenPrivacyPane: (pane: "screen_recording" | "accessibility") => Promise<void>;
  onConnectPeer: (peer: DiscoveredPeer) => Promise<void>;
  onConnectPeerWithPassword: (peer: DiscoveredPeer) => void;
}) {
  const [copiedId, setCopiedId] = useState(false);
  const [toggling, setToggling] = useState(false);
  const [settingSigner, setSettingSigner] = useState(false);

  const handleCopyId = () => {
    if (!status?.formatted_device_id) return;
    void navigator.clipboard.writeText(status.formatted_device_id);
    setCopiedId(true);
    window.setTimeout(() => setCopiedId(false), 1600);
  };

  const handleToggle = async (next: boolean) => {
    setToggling(true);
    try {
      await onToggleHost(next);
    } finally {
      setToggling(false);
    }
  };

  const statusSummary = (() => {
    if (!status) return "初始化中";
    if (!status.host_enabled) return "未开启";
    const parts: string[] = ["已开启"];
    if (status.lan_listen_port) {
      parts.push(`局域网 :${status.lan_listen_port}`);
    }
    if (status.relay_addr) {
      parts.push(status.relay_connected ? "中继在线" : "中继连接中");
    }
    if (status.active_incoming.length > 0) {
      parts.push(`受控中 · ${status.active_incoming.length}`);
    }
    return parts.join(" · ");
  })();

  const missingScreen = Boolean(
    status?.host_enabled &&
      status.permissions.supported &&
      status.permissions.agent_ready &&
      !status.permissions.screen_recording,
  );
  const missingAx = Boolean(
    status?.host_enabled &&
      status.permissions.supported &&
      status.permissions.agent_ready &&
      !status.permissions.accessibility,
  );

  return (
    <div className="peer-view" data-testid="peer-devices-view">
      <div className="peer-self-card">
        <div className="peer-self-main">
          <div className="peer-self-title-row">
            <span className={`peer-dot${status?.host_enabled ? " is-live" : ""}`} />
            <span className="peer-self-name">{status?.device_name ?? "本机"}</span>
            {status?.formatted_device_id && (
              <button
                type="button"
                className="peer-id-chip mono"
                data-testid="peer-self-id-copy"
                title="点击复制本机设备 ID"
                onClick={handleCopyId}
              >
                <span>{status.formatted_device_id}</span>
                {copiedId ? <Check size={12} /> : <Copy size={12} />}
              </button>
            )}
          </div>
          <div className="peer-self-meta mono">
            <span>{statusSummary}</span>
            {status?.relay_error && status.host_enabled && (
              <span className="peer-meta-warn"> · {status.relay_error}</span>
            )}
          </div>
        </div>

        <div className="peer-self-actions">
          {status && status.active_incoming.length > 0 && (
            <Button
              variant="danger"
              size="sm"
              data-testid="peer-disconnect-incoming-btn"
              onClick={() => void onDisconnectIncoming()}
            >
              <PowerOff size={13} />
              断开远控
            </Button>
          )}
          <div className="peer-toggle-inline">
            <span className="peer-toggle-label">允许被连接</span>
            <Switch
              checked={Boolean(status?.host_enabled)}
              disabled={toggling || !status}
              ariaLabel="允许被连接"
              testId="peer-host-toggle"
              onChange={(v) => void handleToggle(v)}
            />
          </div>
          <Button
            variant={status?.account_username ? "ghost" : "secondary"}
            size="sm"
            data-testid="peer-account-btn"
            onClick={onOpenAccount}
          >
            <UserRound size={13} />
            {status?.account_username ? status.account_username : "登录账号"}
          </Button>
          <Button
            variant="secondary"
            size="sm"
            data-testid="peer-settings-btn"
            onClick={onOpenSettings}
          >
            <Settings2 size={13} />
            设置
          </Button>
        </div>
      </div>

      {(missingScreen || missingAx) && (
        <div className="peer-perm-bar">
          <span className="peer-perm-text">
            {missingScreen && missingAx
              ? "缺少屏幕录制与辅助功能权限"
              : missingScreen
                ? "缺少屏幕录制权限"
                : "缺少辅助功能权限"}
          </span>
          <div className="peer-perm-actions">
            {status && !status.permissions.stable_signer && (
              <Button
                size="sm"
                variant="secondary"
                disabled={settingSigner}
                title="更新后保持系统权限"
                onClick={async () => {
                  setSettingSigner(true);
                  try {
                    await onSetupLocalSigner();
                  } finally {
                    setSettingSigner(false);
                  }
                }}
              >
                {settingSigner ? "设置中" : "持久授权"}
              </Button>
            )}
            <Button size="sm" variant="secondary" onClick={() => void onRequestPermissions()}>
              授权
            </Button>
            {missingScreen && (
              <Button
                size="sm"
                variant="ghost"
                onClick={() => void onOpenPrivacyPane("screen_recording")}
              >
                屏幕录制设置
              </Button>
            )}
            {missingAx && (
              <Button
                size="sm"
                variant="ghost"
                onClick={() => void onOpenPrivacyPane("accessibility")}
              >
                辅助功能设置
              </Button>
            )}
          </div>
        </div>
      )}

      <div className="hosts-header-row" style={{ marginTop: 14 }}>
        <span className="section-heading">在线设备 · {peers.length}</span>
        <div className="hosts-header-right">
          <Button
            variant="secondary"
            size="sm"
            data-testid="peer-refresh-btn"
            disabled={discovering}
            onClick={() => void onRefresh()}
          >
            <RefreshCw size={13} className={discovering ? "ui-spin" : undefined} />
            刷新
          </Button>
        </div>
      </div>

      {peers.length === 0 ? (
        <EmptyState
          icon={<Radio size={20} />}
          title="暂无在线 Bastion 设备"
          actions={
            <>
              {!status?.account_username && (
                <Button variant="primary" size="sm" onClick={onOpenAccount}>
                  <UserRound size={13} />
                  登录账号
                </Button>
              )}
              <Button variant="secondary" size="sm" onClick={onOpenSettings}>
                <Settings2 size={13} />
                配置中继与本机权限
              </Button>
            </>
          }
        />
      ) : (
        <div className="host-list" data-testid="peer-list">
          {peers.map((peer) => {
            const isConnecting = connectingDeviceIds.has(peer.device_id);
            const routes: string[] = [];
            if (peer.via_lan) routes.push("局域网");
            if (peer.via_tailscale) routes.push("Tailscale");
            if (peer.via_relay) routes.push("中继");
            const routeText = routes.length > 0 ? routes.join(" · ") : "直连";
            return (
              <div
                key={peer.device_id}
                className={`host-row${isConnecting ? " is-connecting" : ""}`}
                data-testid={`peer-row-${peer.device_id}`}
                onDoubleClick={() => void onConnectPeer(peer)}
              >
                <div className="host-identity">
                  <span
                    className="host-avatar"
                    style={{
                      color: "#9ece6a",
                      background: "color-mix(in srgb, #9ece6a 14%, transparent)",
                      borderColor: "color-mix(in srgb, #9ece6a 26%, transparent)",
                    }}
                  >
                    <Laptop size={13} />
                    <span className="host-live-dot" />
                  </span>

                  <div className="host-title-stack">
                    <div className="host-name-line">
                      <span className="host-name">{peer.device_name}</span>
                      {peer.same_account && (
                        <span className="host-meta-pill is-account">同账号</span>
                      )}
                      <span className="host-meta-pill">{routeText}</span>
                      {peer.is_trusted && !peer.same_account && (
                        <span className="host-meta-pill" title="已信任设备">
                          <ShieldCheck size={11} />
                        </span>
                      )}
                    </div>
                    <div className="host-endpoint mono">
                      <span>{formatPeerId(peer.device_id)}</span>
                      <span> · {peer.os}</span>
                      {peer.lan_addrs[0] && <span> · {peer.lan_addrs[0]}</span>}
                    </div>
                  </div>
                </div>

                <div className="host-row-right">
                  <div className="host-row-tools">
                    {peer.has_password && !peer.is_trusted && (
                      <Button
                        variant="ghost"
                        size="icon"
                        title="密码连接"
                        data-testid={`peer-pw-btn-${peer.device_id}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          onConnectPeerWithPassword(peer);
                        }}
                      >
                        <KeyRound size={14} />
                      </Button>
                    )}
                  </div>
                  <Button
                    variant="secondary"
                    size="sm"
                    data-testid={`peer-connect-btn-${peer.device_id}`}
                    disabled={isConnecting}
                    onClick={(e) => {
                      e.stopPropagation();
                      void onConnectPeer(peer);
                    }}
                  >
                    {isConnecting ? (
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
    </div>
  );
}
