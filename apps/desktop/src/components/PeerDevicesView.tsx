import {
  Check,
  Copy,
  ExternalLink,
  KeyRound,
  Laptop,
  Loader2,
  LogOut,
  PowerOff,
  Radio,
  RefreshCw,
  Settings2,
  ShieldCheck,
  Trash2,
  UserRound,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import {
  openExternalUrl,
  peerGithubDevicePoll,
  peerGithubDeviceStart,
} from "../api";
import {
  parseIpcError,
  type DiscoveredPeer,
  type GithubDeviceStartResult,
  type IncomingApprovalEvent,
  type PeerHostConfigUpdate,
  type PeerRuntimeStatus,
} from "../types";
import {
  Button,
  Dialog,
  EmptyState,
  Field,
  PasswordInput,
  SegmentedControl,
  Switch,
  TextInput,
} from "./ui";

export function formatPeerId(raw: string): string {
  const digits = raw.replace(/\D/g, "");
  if (digits.length === 9) {
    return `${digits.slice(0, 3)} ${digits.slice(3, 6)} ${digits.slice(6, 9)}`;
  }
  return raw;
}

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

export function PeerSettingsModal({
  open,
  status,
  onSave,
  onRevokeTrusted,
  onCheckPermissions,
  onRequestPermissions,
  onSetupLocalSigner,
  onOpenPrivacyPane,
  onClose,
}: {
  open: boolean;
  status: PeerRuntimeStatus | null;
  onSave: (patch: PeerHostConfigUpdate) => Promise<void>;
  onRevokeTrusted: (pubkeyB64: string) => Promise<void>;
  onCheckPermissions: () => Promise<void>;
  onRequestPermissions: () => Promise<void>;
  onSetupLocalSigner: () => Promise<void>;
  onOpenPrivacyPane: (pane: "screen_recording" | "accessibility") => Promise<void>;
  onClose: () => void;
}) {
  const [deviceName, setDeviceName] = useState("");
  const [hostEnabled, setHostEnabled] = useState(false);
  const [allowApproval, setAllowApproval] = useState(true);
  const [accessPassword, setAccessPassword] = useState("");
  const [clearPassword, setClearPassword] = useState(false);
  const [relayAddr, setRelayAddr] = useState("");
  const [relayToken, setRelayToken] = useState("");
  const [clearRelayToken, setClearRelayToken] = useState(false);
  const [saving, setSaving] = useState(false);
  const [checkingPerms, setCheckingPerms] = useState(false);
  const [settingSigner, setSettingSigner] = useState(false);
  const wasOpenRef = useRef(false);

  useEffect(() => {
    if (!open) {
      wasOpenRef.current = false;
      return;
    }
    if (wasOpenRef.current || !status) return;
    wasOpenRef.current = true;
    setDeviceName(status.device_name);
    setHostEnabled(status.host_enabled);
    setAllowApproval(status.allow_approval);
    setAccessPassword("");
    setClearPassword(false);
    setRelayAddr(status.relay_addr ?? "");
    setRelayToken("");
    setClearRelayToken(false);
  }, [open, status]);

  if (!open || !status) return null;

  const handleSave = async () => {
    setSaving(true);
    try {
      const patch: PeerHostConfigUpdate = {
        device_name: deviceName.trim() || status.device_name,
        host_enabled: hostEnabled,
        allow_approval: allowApproval,
        relay_addr: relayAddr.trim(),
      };
      if (clearPassword) {
        patch.access_password = "";
      } else if (accessPassword.trim()) {
        patch.access_password = accessPassword.trim();
      }
      if (clearRelayToken) {
        patch.relay_token = "";
      } else if (relayToken.trim()) {
        patch.relay_token = relayToken.trim();
      }
      await onSave(patch);
      onClose();
    } catch {
      // Error toast is already displayed by caller; keep modal open for edits.
    } finally {
      setSaving(false);
    }
  };

  const handleRefreshPerms = async () => {
    setCheckingPerms(true);
    try {
      await onCheckPermissions();
    } finally {
      setCheckingPerms(false);
    }
  };

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title="直连与被控设置"
      size="wide"
      testId="peer-settings-modal"
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            取消
          </Button>
          <Button
            variant="primary"
            disabled={saving}
            data-testid="peer-settings-save-btn"
            onClick={() => void handleSave()}
          >
            {saving ? "保存中" : "保存"}
          </Button>
        </>
      }
    >
      <div className="peer-settings-grid">
        <Field label="设备名称" full>
          <TextInput
            value={deviceName}
            onChange={(e) => setDeviceName(e.target.value)}
            placeholder="例如 Mac mini"
          />
        </Field>

        <div className="peer-switch-row">
          <span>允许此 Mac 被连接</span>
          <Switch checked={hostEnabled} onChange={setHostEnabled} ariaLabel="允许此 Mac 被连接" />
        </div>

        <div className="peer-switch-row">
          <span>首次连接弹窗确认</span>
          <Switch checked={allowApproval} onChange={setAllowApproval} ariaLabel="首次连接弹窗确认" />
        </div>

        <Field label="访问密码" full>
          <div className="peer-inline-field">
            <PasswordInput
              value={accessPassword}
              onChange={(e) => {
                setAccessPassword(e.target.value);
                setClearPassword(false);
              }}
              placeholder={
                status.has_access_password && !clearPassword
                  ? "已设置，留空保持不变"
                  : "无人值守访问密码，可留空"
              }
            />
            {status.has_access_password && !clearPassword && (
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  setAccessPassword("");
                  setClearPassword(true);
                }}
              >
                清除
              </Button>
            )}
          </div>
        </Field>

        <div className="peer-section-divider" />

        <Field label="公网中继地址" full>
          <TextInput
            mono
            value={relayAddr}
            onChange={(e) => setRelayAddr(e.target.value)}
            placeholder="host:24433"
            data-testid="peer-relay-addr-input"
          />
        </Field>

        <Field label="中继访问令牌" full>
          <div className="peer-inline-field">
            <PasswordInput
              value={relayToken}
              onChange={(e) => {
                setRelayToken(e.target.value);
                setClearRelayToken(false);
              }}
              placeholder={
                status.has_relay_token && !clearRelayToken
                  ? "已设置，留空保持不变"
                  : "输入中继访问令牌"
              }
              data-testid="peer-relay-token-input"
            />
            {status.has_relay_token && !clearRelayToken && (
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  setRelayToken("");
                  setClearRelayToken(true);
                }}
              >
                清除
              </Button>
            )}
          </div>
        </Field>

        {status.permissions.supported && (
          <>
            <div className="peer-section-divider" />
            <div className="peer-perm-section">
              <div className="peer-perm-header">
                <span className="ui-field-label">系统权限</span>
                <div className="peer-perm-actions">
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={checkingPerms}
                    onClick={() => void handleRefreshPerms()}
                  >
                    {checkingPerms ? "检查中" : "重新检查"}
                  </Button>
                  <Button size="sm" variant="secondary" onClick={() => void onRequestPermissions()}>
                    授权
                  </Button>
                </div>
              </div>
              <div className="peer-perm-pills">
                <button
                  type="button"
                  className={`peer-perm-pill${status.permissions.screen_recording ? " is-ok" : ""}`}
                  onClick={() => void onOpenPrivacyPane("screen_recording")}
                >
                  <span>屏幕录制</span>
                  <span className="mono">
                    {status.permissions.screen_recording ? "已授权" : "去设置"}
                  </span>
                </button>
                <button
                  type="button"
                  className={`peer-perm-pill${status.permissions.accessibility ? " is-ok" : ""}`}
                  onClick={() => void onOpenPrivacyPane("accessibility")}
                >
                  <span>辅助功能</span>
                  <span className="mono">
                    {status.permissions.accessibility ? "已授权" : "去设置"}
                  </span>
                </button>
                <button
                  type="button"
                  data-testid="peer-setup-signer-btn"
                  disabled={settingSigner}
                  title="更新后保持系统权限"
                  className={`peer-perm-pill is-wide${status.permissions.stable_signer ? " is-ok" : ""}`}
                  onClick={async () => {
                    setSettingSigner(true);
                    try {
                      await onSetupLocalSigner();
                    } finally {
                      setSettingSigner(false);
                    }
                  }}
                >
                  <span>持久授权</span>
                  <span className="mono">
                    {settingSigner
                      ? "设置中"
                      : status.permissions.stable_signer
                        ? "已启用"
                        : "启用"}
                  </span>
                </button>
              </div>
            </div>
          </>
        )}

        {status.trusted_peers.length > 0 && (
          <>
            <div className="peer-section-divider" />
            <div className="peer-trusted-section">
              <span className="ui-field-label">已信任设备 · {status.trusted_peers.length}</span>
              <div className="peer-trusted-list">
                {status.trusted_peers.map((tp) => (
                  <div key={tp.pubkey_b64} className="peer-trusted-row">
                    <div>
                      <div className="peer-trusted-name">{tp.device_name}</div>
                      <div className="peer-trusted-id mono">{formatPeerId(tp.device_id)}</div>
                    </div>
                    <Button
                      variant="ghost"
                      size="icon"
                      title="移除信任"
                      onClick={() => void onRevokeTrusted(tp.pubkey_b64)}
                    >
                      <Trash2 size={13} />
                    </Button>
                  </div>
                ))}
              </div>
            </div>
          </>
        )}
      </div>
    </Dialog>
  );
}

export function PeerApprovalModal({
  request,
  onRespond,
}: {
  request: IncomingApprovalEvent | null;
  onRespond: (requestId: string, allow: boolean, remember: boolean) => Promise<void>;
}) {
  const [remember, setRemember] = useState(true);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (request) setRemember(true);
  }, [request]);

  if (!request) return null;

  const submit = async (allow: boolean) => {
    setSubmitting(true);
    try {
      await onRespond(request.request_id, allow, allow && remember);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog
      open
      onClose={() => void submit(false)}
      title="远程控制请求"
      size="sm"
      testId="peer-approval-modal"
      footer={
        <>
          <Button variant="secondary" disabled={submitting} onClick={() => void submit(false)}>
            拒绝
          </Button>
          <Button
            variant="primary"
            disabled={submitting}
            data-testid="peer-approval-allow-btn"
            onClick={() => void submit(true)}
          >
            允许
          </Button>
        </>
      }
    >
      <div className="peer-approval-body">
        <div className="peer-approval-peer">{request.controller_name}</div>
        <div className="peer-approval-meta mono">
          {request.formatted_device_id} · {request.transport}
        </div>
        <div className="peer-sas-box mono">{request.verification_code}</div>
        <div className="peer-switch-row" style={{ marginTop: 12 }}>
          <span>记住此设备</span>
          <Switch checked={remember} onChange={setRemember} ariaLabel="记住此设备" />
        </div>
      </div>
    </Dialog>
  );
}

export function PeerPasswordModal({
  target,
  errorMessage,
  onSubmit,
  onClose,
}: {
  target: {
    deviceId: string;
    deviceName: string;
    pubkeyB64?: string | null;
    lanAddrs: string[];
  } | null;
  errorMessage?: string | null;
  onSubmit: (password: string, remember: boolean) => Promise<void>;
  onClose: () => void;
}) {
  const [password, setPassword] = useState("");
  const [remember, setRemember] = useState(true);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (target) {
      setPassword("");
      setRemember(true);
    }
  }, [target]);

  if (!target) return null;

  const run = async () => {
    if (!password.trim()) return;
    setBusy(true);
    try {
      await onSubmit(password, remember);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title="输入访问密码"
      size="sm"
      testId="peer-password-modal"
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            取消
          </Button>
          <Button
            variant="primary"
            disabled={busy || !password.trim()}
            data-testid="peer-password-submit-btn"
            onClick={() => void run()}
          >
            {busy ? "连接中" : "连接"}
          </Button>
        </>
      }
    >
      <div className="peer-approval-body">
        <div className="peer-approval-peer">{target.deviceName}</div>
        <div className="peer-approval-meta mono">{formatPeerId(target.deviceId)}</div>
        {errorMessage && <div className="peer-error-inline">{errorMessage}</div>}
        <div style={{ marginTop: 12 }}>
          <PasswordInput
            autoFocus
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="被控设备访问密码"
            onKeyDown={(e) => {
              if (e.key === "Enter") void run();
            }}
          />
        </div>
        <div className="peer-switch-row" style={{ marginTop: 12 }}>
          <span>记住此设备</span>
          <Switch checked={remember} onChange={setRemember} ariaLabel="记住此设备" />
        </div>
      </div>
    </Dialog>
  );
}

export function PeerAccountModal({
  open,
  status,
  onLogin,
  onRegister,
  onGithubLoggedIn,
  onLogout,
  onClose,
}: {
  open: boolean;
  status: PeerRuntimeStatus | null;
  onLogin: (relayAddr: string, username: string, password: string) => Promise<void>;
  onRegister: (
    relayAddr: string,
    username: string,
    password: string,
    inviteCode: string,
  ) => Promise<void>;
  onGithubLoggedIn: (nextStatus: PeerRuntimeStatus) => void;
  onLogout: () => Promise<void>;
  onClose: () => void;
}) {
  const [mode, setMode] = useState<"github" | "login" | "register">("github");
  const [relayAddr, setRelayAddr] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [inviteCode, setInviteCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [ghFlow, setGhFlow] = useState<GithubDeviceStartResult | null>(null);
  const [ghCopied, setGhCopied] = useState(false);
  const pollTimerRef = useRef<number | null>(null);
  const pollCancelledRef = useRef(false);
  const wasOpenRef = useRef(false);

  const stopGithubPolling = () => {
    pollCancelledRef.current = true;
    if (pollTimerRef.current !== null) {
      window.clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }
    setGhFlow(null);
  };

  useEffect(() => {
    if (!open) {
      wasOpenRef.current = false;
      stopGithubPolling();
      return;
    }
    if (wasOpenRef.current) return;
    wasOpenRef.current = true;
    setRelayAddr(status?.relay_addr ?? "");
    setUsername("");
    setPassword("");
    setInviteCode("");
    setErrorMsg(null);
    setGhFlow(null);
    setGhCopied(false);
    setMode("github");
  }, [open, status?.relay_addr]);

  useEffect(() => {
    return () => {
      pollCancelledRef.current = true;
      if (pollTimerRef.current !== null) {
        window.clearTimeout(pollTimerRef.current);
      }
    };
  }, []);

  if (!open) return null;

  const loggedInUser = status?.account_username ?? null;

  const scheduleGithubPoll = (addr: string, flowId: string, delaySecs: number) => {
    if (pollCancelledRef.current) return;
    pollTimerRef.current = window.setTimeout(async () => {
      pollTimerRef.current = null;
      if (pollCancelledRef.current) return;
      try {
        const res = await peerGithubDevicePoll(addr, flowId);
        if (pollCancelledRef.current) return;
        if (res.state === "completed") {
          stopGithubPolling();
          onGithubLoggedIn(res.status);
          onClose();
        } else {
          scheduleGithubPoll(addr, flowId, Math.max(1, res.interval));
        }
      } catch (err) {
        if (pollCancelledRef.current) return;
        stopGithubPolling();
        setErrorMsg(parseIpcError(err).message);
      }
    }, Math.max(1, delaySecs) * 1000);
  };

  const startGithubLogin = async () => {
    const addr = relayAddr.trim();
    if (!addr || busy) return;
    stopGithubPolling();
    setBusy(true);
    setErrorMsg(null);
    try {
      const started = await peerGithubDeviceStart(addr, inviteCode.trim());
      setGhFlow(started);
      try {
        await navigator.clipboard.writeText(started.user_code);
        setGhCopied(true);
        window.setTimeout(() => setGhCopied(false), 1800);
      } catch {
        // Ignore clipboard denial in headless tests
      }
      void openExternalUrl(started.verification_uri).catch(() => {});
      pollCancelledRef.current = false;
      scheduleGithubPoll(addr, started.flow_id, started.interval);
    } catch (err) {
      setErrorMsg(parseIpcError(err).message);
    } finally {
      setBusy(false);
    }
  };

  const submit = async () => {
    if (mode === "github") {
      await startGithubLogin();
      return;
    }
    if (!relayAddr.trim() || !username.trim() || !password) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      if (mode === "register") {
        await onRegister(relayAddr.trim(), username.trim(), password, inviteCode.trim());
      } else {
        await onLogin(relayAddr.trim(), username.trim(), password);
      }
      onClose();
    } catch (err) {
      setErrorMsg(parseIpcError(err).message);
    } finally {
      setBusy(false);
    }
  };

  const handleLogout = async () => {
    setBusy(true);
    setErrorMsg(null);
    try {
      await onLogout();
      onClose();
    } catch (err) {
      setErrorMsg(parseIpcError(err).message);
    } finally {
      setBusy(false);
    }
  };

  if (loggedInUser) {
    return (
      <Dialog
        open={open}
        onClose={onClose}
        title="账号"
        size="sm"
        testId="peer-account-modal"
        footer={
          <>
            <Button variant="secondary" onClick={onClose}>
              关闭
            </Button>
            <Button
              variant="danger"
              disabled={busy}
              data-testid="peer-account-logout-btn"
              onClick={() => void handleLogout()}
            >
              <LogOut size={13} />
              {busy ? "退出中" : "退出登录"}
            </Button>
          </>
        }
      >
        <div className="peer-settings-grid">
          <div className="peer-account-card">
            <div>
              <div className="peer-account-user">{loggedInUser}</div>
              <div className="peer-account-meta mono">
                {status?.relay_addr ?? "未配置中继"}
                {status?.host_enabled
                  ? ` · ${status.relay_connected ? "在线" : "连接中"}`
                  : " · 未开启被控"}
              </div>
            </div>
            <span className={`peer-dot${status?.relay_connected ? " is-live" : ""}`} />
          </div>
          {errorMsg && <div className="peer-account-error">{errorMsg}</div>}
        </div>
      </Dialog>
    );
  }

  const canSubmit =
    mode === "github"
      ? Boolean(relayAddr.trim() && !busy && !ghFlow)
      : Boolean(relayAddr.trim() && username.trim() && password.length >= 6 && !busy);

  return (
    <Dialog
      open={open}
      onClose={() => {
        stopGithubPolling();
        onClose();
      }}
      title="账号登录"
      size="sm"
      testId="peer-account-modal"
      footer={
        <>
          <Button
            variant="secondary"
            onClick={() => {
              stopGithubPolling();
              onClose();
            }}
          >
            取消
          </Button>
          {!ghFlow && (
            <Button
              variant="primary"
              disabled={!canSubmit}
              data-testid="peer-account-submit-btn"
              onClick={() => void submit()}
            >
              {busy
                ? "连接中"
                : mode === "github"
                  ? "使用 GitHub 登录"
                  : mode === "register"
                    ? "注册并登录"
                    : "登录"}
            </Button>
          )}
        </>
      }
    >
      <div className="peer-settings-grid">
        <SegmentedControl
          value={mode}
          fullWidth
          testId="peer-account-mode-seg"
          options={[
            { value: "github", label: "GitHub" },
            { value: "login", label: "账号登录" },
            { value: "register", label: "注册" },
          ]}
          onChange={(v) => {
            stopGithubPolling();
            setMode(v);
            setErrorMsg(null);
          }}
        />

        <Field label="中继地址" full>
          <TextInput
            mono
            disabled={Boolean(ghFlow)}
            value={relayAddr}
            onChange={(e) => setRelayAddr(e.target.value)}
            placeholder="host:24433"
            data-testid="peer-account-relay-input"
            onKeyDown={(e) => {
              if (e.key === "Enter" && canSubmit) void submit();
            }}
          />
        </Field>

        {mode === "github" ? (
          ghFlow ? (
            <div className="peer-github-box" data-testid="peer-github-code-box">
              <div className="peer-github-code-row">
                <span className="peer-github-code mono" data-testid="peer-github-user-code">
                  {ghFlow.user_code}
                </span>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => {
                    void navigator.clipboard.writeText(ghFlow.user_code);
                    setGhCopied(true);
                    window.setTimeout(() => setGhCopied(false), 1600);
                  }}
                >
                  {ghCopied ? <Check size={13} /> : <Copy size={13} />}
                  {ghCopied ? "已复制" : "复制"}
                </Button>
              </div>
              <div className="peer-github-status">
                <Loader2 size={13} className="ui-spin" />
                <span>等待 GitHub 授权</span>
                <Button
                  size="sm"
                  variant="secondary"
                  style={{ marginLeft: "auto" }}
                  onClick={() => void openExternalUrl(ghFlow.verification_uri)}
                >
                  <ExternalLink size={12} />
                  打开 GitHub
                </Button>
              </div>
            </div>
          ) : (
            <Field label="邀请码" full>
              <PasswordInput
                value={inviteCode}
                onChange={(e) => setInviteCode(e.target.value)}
                placeholder="白名单账号或已登录过可留空"
                data-testid="peer-account-invite-input"
                onKeyDown={(e) => {
                  if (e.key === "Enter" && canSubmit) void submit();
                }}
              />
            </Field>
          )
        ) : (
          <>
            <Field label="账号" full>
              <TextInput
                autoFocus
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="用户名或邮箱"
                data-testid="peer-account-username-input"
              />
            </Field>

            <Field label="密码" full>
              <PasswordInput
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="至少 6 位"
                data-testid="peer-account-password-input"
                onKeyDown={(e) => {
                  if (e.key === "Enter" && canSubmit) void submit();
                }}
              />
            </Field>

            {mode === "register" && (
              <Field label="邀请码" full>
                <PasswordInput
                  value={inviteCode}
                  onChange={(e) => setInviteCode(e.target.value)}
                  placeholder="中继访问令牌，开放服务器可留空"
                  data-testid="peer-account-invite-input"
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && canSubmit) void submit();
                  }}
                />
              </Field>
            )}
          </>
        )}

        {errorMsg && (
          <div className="peer-account-error" data-testid="peer-account-error">
            {errorMsg}
          </div>
        )}
      </div>
    </Dialog>
  );
}
