import { Trash2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { PeerHostConfigUpdate, PeerRuntimeStatus } from "../../types";
import {
  Button,
  Dialog,
  Field,
  PasswordInput,
  Switch,
  TextInput,
} from "../ui";
import { formatPeerId } from "./formatPeerId";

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
