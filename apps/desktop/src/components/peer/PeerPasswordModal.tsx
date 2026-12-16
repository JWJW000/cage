import { useEffect, useState } from "react";
import {
  Button,
  Dialog,
  PasswordInput,
  Switch,
} from "../ui";
import { formatPeerId } from "./formatPeerId";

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
