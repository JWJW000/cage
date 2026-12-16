import { Loader2, Monitor } from "lucide-react";
import { useState } from "react";
import {
  Button,
  Dialog,
  Field,
  PasswordInput,
  SegmentedControl,
  Switch,
  TextInput,
} from "../ui";

export function DesktopLaunchModal({
  sourceLabel,
  sourceHostname,
  sourceUsername,
  tunnelJumpName,
  defaultProtocol,
  detectedProtocol,
  detectedPort,
  desktopEnvAvailable,
  onSubmit,
  onClose,
}: {
  sourceLabel: string;
  sourceHostname: string;
  sourceUsername: string;
  tunnelJumpName: string;
  defaultProtocol?: "rdp" | "vnc" | "stream";
  detectedProtocol?: "rdp" | "vnc" | "stream" | null;
  detectedPort?: number | null;
  desktopEnvAvailable?: boolean;
  onSubmit: (payload: {
    protocol: "rdp" | "vnc" | "stream";
    port: number;
    useSshTunnel: boolean;
    username: string;
    password: string;
    saveProfile: boolean;
  }) => Promise<void>;
  onClose: () => void;
}) {
  const initProto: "rdp" | "vnc" | "stream" =
    detectedProtocol === "stream"
      ? "stream"
      : detectedProtocol === "vnc"
        ? "vnc"
        : detectedProtocol === "rdp"
          ? "rdp"
          : defaultProtocol === "stream"
            ? "stream"
            : defaultProtocol === "vnc"
              ? "vnc"
              : "rdp";
  const [protocol, setProtocol] = useState<"rdp" | "vnc" | "stream">(initProto);
  const [port, setPort] = useState(
    String(
      detectedPort || (initProto === "stream" ? 22 : initProto === "vnc" ? 5900 : 3389),
    ),
  );
  const [useSshTunnel, setUseSshTunnel] = useState(true);
  const [username, setUsername] = useState(sourceUsername);
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState<null | "connect" | "save">(null);

  const handleProtoSwitch = (next: "rdp" | "vnc" | "stream") => {
    const trimmed = port.trim();
    if (!trimmed || trimmed === "22" || trimmed === "3389" || trimmed === "5900") {
      setPort(next === "stream" ? "22" : next === "vnc" ? "5900" : "3389");
    }
    setProtocol(next);
  };

  const canConnect =
    submitting === null && (protocol === "vnc" || protocol === "stream" || Boolean(username.trim()));

  const run = async (saveProfile: boolean) => {
    if (!canConnect) return;
    setSubmitting(saveProfile ? "save" : "connect");
    const parsedPort = Number.parseInt(port, 10);
    const effectivePort = Number.isNaN(parsedPort)
      ? protocol === "stream"
        ? 22
        : protocol === "vnc"
          ? 5900
          : 3389
      : Math.max(1, Math.min(65535, parsedPort));
    try {
      await onSubmit({
        protocol,
        port: effectivePort,
        useSshTunnel: protocol === "stream" ? false : useSshTunnel,
        username: username.trim(),
        password: protocol === "stream" ? "" : password,
        saveProfile,
      });
    } finally {
      setSubmitting(null);
    }
  };

  return (
    <Dialog
      size="sm"
      onClose={onClose}
      icon={<Monitor size={14} style={{ color: "var(--accent)" }} />}
      title={`远程桌面 · ${sourceLabel}`}
      testId="desktop-launch-modal"
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            取消
          </Button>
          <Button
            variant="secondary"
            data-testid="desktop-launch-save-btn"
            disabled={!canConnect}
            onClick={() => void run(true)}
          >
            {submitting === "save" ? (
              <>
                <Loader2 size={13} className="ui-spin" />
                保存中
              </>
            ) : (
              "保存并连接"
            )}
          </Button>
          <Button
            variant="primary"
            data-testid="desktop-launch-connect-btn"
            disabled={!canConnect}
            onClick={() => void run(false)}
          >
            {submitting === "connect" ? (
              <>
                <Loader2 size={13} className="ui-spin" />
                连接中
              </>
            ) : (
              "连接"
            )}
          </Button>
        </>
      }
    >
      {detectedProtocol && detectedPort ? (
        <div className="desktop-launch-status is-ready mono" data-testid="desktop-launch-status">
          <span className="desktop-ready-dot" />
          <span>
            已检测到 {detectedProtocol.toUpperCase()} · {detectedPort}
          </span>
        </div>
      ) : desktopEnvAvailable ? (
        <div className="desktop-launch-status mono" data-testid="desktop-launch-status">
          <span>未检测到远程桌面服务</span>
        </div>
      ) : null}

      <Field label="协议">
        <SegmentedControl
          fullWidth
          testId="desktop-launch-protocol"
          value={protocol}
          onChange={handleProtoSwitch}
          options={[
            { value: "stream", label: "视频流" },
            { value: "rdp", label: "RDP" },
            { value: "vnc", label: "VNC" },
          ]}
        />
      </Field>

      {protocol === "stream" ? (
        <Field label="目标主机">
          <TextInput mono disabled value={`${sourceHostname} · ${tunnelJumpName}`} />
        </Field>
      ) : (
        <>
          <div className="host-port-grid">
            <Field label="目标地址">
              <TextInput
                mono
                disabled
                value={useSshTunnel ? `127.0.0.1 · ↳ ${tunnelJumpName}` : sourceHostname}
              />
            </Field>
            <Field label="端口">
              <TextInput
                mono
                data-testid="desktop-launch-port"
                value={port}
                onChange={(e) => setPort(e.target.value)}
              />
            </Field>
          </div>

          <div className="switch-row">
            <span>通过 SSH 隧道连接</span>
            <Switch
              checked={useSshTunnel}
              onChange={setUseSshTunnel}
              ariaLabel="通过 SSH 隧道连接"
              testId="desktop-launch-tunnel-switch"
            />
          </div>

          <Field label="用户名">
            <TextInput
              mono
              data-testid="desktop-launch-username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder={protocol === "vnc" ? "可选" : "Administrator"}
            />
          </Field>

          <Field label="密码">
            <PasswordInput
              autoFocus
              data-testid="desktop-launch-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder={protocol === "vnc" ? "无密码可留空" : ""}
              onKeyDown={(e) => {
                if (e.key === "Enter") void run(false);
              }}
            />
          </Field>
        </>
      )}
    </Dialog>
  );
}
