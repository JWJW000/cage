import {
  KeyRound,
  Loader2,
  Server,
  SlidersHorizontal,
} from "lucide-react";
import { useMemo, useState } from "react";
import type { HostProfile, HostProtocol, LocalSshKeyInfo, SshConfigHostInput } from "../../types";
import {
  Button,
  ColorPicker,
  Dialog,
  Field,
  PasswordInput,
  SegmentedControl,
  Switch,
  TextInput,
} from "../ui";
import { KeyPickerField } from "./KeyPickerField";

export interface SavedHostConnectPayload {
  host: HostProfile;
  transientPassword?: string | null;
  transientPassphrase?: string | null;
}

type HostPropsTab = "connection" | "auth" | "advanced";

export function HostModal({
  initial,
  defaultTarget = "vault",
  defaultProtocol = "ssh",
  defaultUser,
  localKeys,
  existingHosts,
  onKeysChanged,
  onSaveVault,
  onSaveSshConfig,
  onSaveAndConnect,
  onClose,
}: {
  initial: HostProfile | null;
  defaultTarget?: "vault" | "ssh_config";
  defaultProtocol?: "ssh" | "rdp" | "vnc" | "stream";
  defaultUser: string;
  localKeys: LocalSshKeyInfo[];
  existingHosts: HostProfile[];
  onKeysChanged: () => Promise<void>;
  onSaveVault: (
    host: HostProfile,
    password: string | null,
    clearPassword: boolean,
  ) => Promise<HostProfile>;
  onSaveSshConfig: (
    input: SshConfigHostInput,
    password: string | null,
    clearPassword: boolean,
  ) => Promise<HostProfile>;
  onSaveAndConnect: (payload: SavedHostConnectPayload) => Promise<void>;
  onClose: () => void;
}) {
  const isEditing = Boolean(initial);
  const initialProto: "ssh" | "rdp" | "vnc" | "stream" = initial
    ? initial.protocol?.toLowerCase() === "rdp"
      ? "rdp"
      : initial.protocol?.toLowerCase() === "vnc"
        ? "vnc"
        : initial.protocol?.toLowerCase() === "stream"
          ? "stream"
          : "ssh"
    : defaultTarget === "ssh_config"
      ? "ssh"
      : defaultProtocol;
  const initialRes =
    initial?.desktop_width && initial?.desktop_height
      ? `${initial.desktop_width}x${initial.desktop_height}`
      : "";
  const [section, setSection] = useState<HostPropsTab>("connection");
  const [protocol, setProtocol] = useState<"ssh" | "rdp" | "vnc" | "stream">(initialProto);
  const [target, setTarget] = useState<"vault" | "ssh_config">(
    initial?.source === "ssh_config" ? "ssh_config" : defaultTarget,
  );
  const [name, setName] = useState(initial?.name ?? "");
  const [group, setGroup] = useState(
    initial?.group ?? (initialProto !== "ssh" ? "桌面主机" : "默认"),
  );
  const [hostname, setHostname] = useState(initial?.hostname ?? "");
  const [port, setPort] = useState(
    String(initial?.port ?? (initialProto === "rdp" ? 3389 : initialProto === "vnc" ? 5900 : 22)),
  );
  const [username, setUsername] = useState(
    initial?.username ?? (initialProto === "rdp" ? "Administrator" : defaultUser),
  );
  const [domain, setDomain] = useState(initial?.domain ?? "");
  const [resolution, setResolution] = useState(initialRes);
  const [authKind, setAuthKind] = useState(initial?.auth_kind ?? "auto");
  const [identityFile, setIdentityFile] = useState(initial?.identity_file ?? "");
  const [proxyJump, setProxyJump] = useState(initial?.proxy_jump ?? "");
  const [customJumpMode, setCustomJumpMode] = useState(false);
  const [keepaliveSecs, setKeepaliveSecs] = useState(String(initial?.keepalive_secs ?? 20));
  const [forwardAgent, setForwardAgent] = useState(Boolean(initial?.forward_agent));
  const [startupCommand, setStartupCommand] = useState(initial?.startup_command ?? "");
  const [color, setColor] = useState(initial?.color ?? "blue");
  const [password, setPassword] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [rememberPassword, setRememberPassword] = useState(true);
  const [clearPassword, setClearPassword] = useState(false);
  const [savingMode, setSavingMode] = useState<null | "save" | "connect">(null);

  const isDesktop = protocol === "rdp" || protocol === "vnc" || protocol === "stream";
  const isSshConfig = !isDesktop && target === "ssh_config";
  const jumpCandidates = useMemo(
    () =>
      existingHosts.filter(
        (h) =>
          h.id !== initial?.id &&
          h.name !== initial?.name &&
          (!h.protocol || h.protocol.toLowerCase() === "ssh"),
      ),
    [existingHosts, initial],
  );
  const existingGroups = useMemo(() => {
    const set = new Set<string>(["默认"]);
    for (const h of existingHosts) {
      if (h.source === "vault" && h.group) set.add(h.group);
    }
    return Array.from(set);
  }, [existingHosts]);

  const handleProtocolChange = (next: "ssh" | "rdp" | "vnc" | "stream") => {
    const defaultPorts = new Set(["", "22", "3389", "5900"]);
    const nextDefaultPort = next === "rdp" ? "3389" : next === "vnc" ? "5900" : "22";
    if (defaultPorts.has(port.trim())) {
      setPort(nextDefaultPort);
    }
    if (next !== "ssh") {
      setTarget("vault");
      if (next === "rdp" && (!username.trim() || username === defaultUser)) {
        setUsername(initial?.username || "Administrator");
      }
    }
    setProtocol(next);
  };

  const jumpMatchesCandidate = jumpCandidates.some((h) => h.name === proxyJump);
  const showCustomJumpInput = customJumpMode || Boolean(proxyJump && !jumpMatchesCandidate);
  const showPassword =
    protocol === "rdp" || protocol === "vnc" || authKind === "auto" || authKind === "password";
  const showKeyPicker =
    (protocol === "ssh" || protocol === "stream") && (authKind === "auto" || authKind === "key");
  const showPassphrase = (protocol === "ssh" || protocol === "stream") && authKind === "key";

  const canSubmit = Boolean(hostname.trim()) && savingMode === null;

  const persistHost = async (andConnect: boolean) => {
    if (!hostname.trim()) return;
    setSavingMode(andConnect ? "connect" : "save");
    try {
      const defaultPortNum = protocol === "rdp" ? 3389 : protocol === "vnc" ? 5900 : 22;
      const parsedPort = Number.parseInt(port, 10);
      const effectivePort = Number.isNaN(parsedPort)
        ? defaultPortNum
        : Math.max(1, Math.min(65535, parsedPort));
      const parsedKa = Number.parseInt(keepaliveSecs, 10);
      const effectiveKa = Number.isNaN(parsedKa) ? 20 : Math.max(5, Math.min(300, parsedKa));
      const effectiveIdentity =
        isDesktop || authKind === "password" || authKind === "agent"
          ? null
          : identityFile.trim() || null;
      const passwordToSave = showPassword && rememberPassword && password ? password : null;
      const transientPassword = showPassword && !rememberPassword && password ? password : null;
      let desktopWidth: number | null = null;
      let desktopHeight: number | null = null;
      if (isDesktop && resolution.includes("x")) {
        const [wStr, hStr] = resolution.split("x");
        const w = Number.parseInt(wStr, 10);
        const h = Number.parseInt(hStr, 10);
        if (!Number.isNaN(w) && !Number.isNaN(h)) {
          desktopWidth = w;
          desktopHeight = h;
        }
      }

      let savedHost: HostProfile;
      if (isSshConfig) {
        const alias = (name.trim() || hostname.trim()).replace(/\s+/g, "-");
        savedHost = await onSaveSshConfig(
          {
            original_alias: initial?.source === "ssh_config" ? initial.name : null,
            config_file: initial?.config_file ?? null,
            alias,
            hostname: hostname.trim(),
            port: effectivePort,
            username: username.trim() || defaultUser,
            identity_file: effectiveIdentity,
            proxy_jump: proxyJump.trim() || null,
            keepalive_secs: effectiveKa,
            forward_agent: forwardAgent,
          },
          passwordToSave,
          clearPassword,
        );
        savedHost = { ...savedHost, auth_kind: authKind };
      } else {
        const effectiveUsername =
          protocol === "vnc"
            ? username.trim()
            : username.trim() || (protocol === "rdp" ? "Administrator" : defaultUser);
        const profile: HostProfile = {
          id: initial?.id ?? `host-${Date.now()}`,
          name: name.trim() || hostname.trim(),
          protocol: protocol as HostProtocol,
          hostname: hostname.trim(),
          port: effectivePort,
          username: effectiveUsername,
          domain: protocol === "rdp" ? domain.trim() || null : null,
          auth_kind: protocol === "rdp" || protocol === "vnc" ? "password" : authKind,
          identity_file: effectiveIdentity,
          proxy_jump: proxyJump.trim() || null,
          desktop_width: desktopWidth,
          desktop_height: desktopHeight,
          group: group.trim() || "默认",
          tags: initial?.tags ?? [],
          color,
          startup_command: isDesktop ? null : startupCommand.trim() || null,
          keepalive_secs: effectiveKa,
          forward_agent: isDesktop ? false : forwardAgent,
          source: "vault",
          config_file: null,
          last_connected_at: initial?.last_connected_at ?? null,
          has_saved_password: initial?.has_saved_password ?? false,
        };
        savedHost = await onSaveVault(profile, passwordToSave, clearPassword);
      }

      onClose();
      if (andConnect) {
        await onSaveAndConnect({
          host: savedHost,
          transientPassword,
          transientPassphrase: showPassphrase && passphrase ? passphrase : null,
        });
      }
    } finally {
      setSavingMode(null);
    }
  };

  return (
    <Dialog
      size="wide"
      flushBody
      onClose={onClose}
      title={isEditing ? (isSshConfig ? "编辑 SSH Config" : "编辑主机") : "新建主机"}
      testId="host-modal"
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            取消
          </Button>
          <Button
            variant="secondary"
            data-testid="host-save-btn"
            disabled={!canSubmit}
            onClick={() => void persistHost(false)}
          >
            {savingMode === "save" ? (
              <>
                <Loader2 size={13} className="ui-spin" />
                保存中
              </>
            ) : (
              "保存"
            )}
          </Button>
          <Button
            variant="primary"
            data-testid="host-save-connect-btn"
            disabled={!canSubmit}
            onClick={() => void persistHost(true)}
          >
            {savingMode === "connect" ? (
              <>
                <Loader2 size={13} className="ui-spin" />
                连接中
              </>
            ) : (
              "保存并连接"
            )}
          </Button>
        </>
      }
    >
      <div className="props-split">
        <nav className="props-sidebar">
          <button
            type="button"
            data-testid="host-tab-connection"
            className={`props-nav-item${section === "connection" ? " active" : ""}`}
            onClick={() => setSection("connection")}
          >
            <span className="props-nav-label">
              <Server size={13} />
              <span>连接</span>
            </span>
          </button>
          <button
            type="button"
            data-testid="host-tab-auth"
            className={`props-nav-item${section === "auth" ? " active" : ""}`}
            onClick={() => setSection("auth")}
          >
            <span className="props-nav-label">
              <KeyRound size={13} />
              <span>用户身份验证</span>
            </span>
          </button>
          <button
            type="button"
            data-testid="host-tab-advanced"
            className={`props-nav-item${section === "advanced" ? " active" : ""}`}
            onClick={() => setSection("advanced")}
          >
            <span className="props-nav-label">
              <SlidersHorizontal size={13} />
              <span>高级</span>
            </span>
          </button>
        </nav>

        <div className="props-content">
          {section === "connection" && (
            <>
              {(!isEditing || initial?.source !== "ssh_config") && (
                <Field label="协议">
                  <SegmentedControl
                    fullWidth
                    testId="host-protocol-segment"
                    value={protocol}
                    onChange={handleProtocolChange}
                    options={[
                      { value: "ssh", label: "SSH" },
                      { value: "stream", label: "视频流" },
                      { value: "rdp", label: "RDP" },
                      { value: "vnc", label: "VNC" },
                    ]}
                  />
                </Field>
              )}

              <Field label={isSshConfig ? "别名" : "名称"}>
                <TextInput
                  autoFocus
                  mono={isSshConfig}
                  data-testid="host-input-name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={
                    protocol === "rdp"
                      ? "win-server"
                      : protocol === "vnc"
                        ? "ubuntu-gui"
                        : protocol === "stream"
                          ? "mac-mini"
                          : "prod-api"
                  }
                />
              </Field>

              <div className="host-port-grid">
                <Field label="主机">
                  <TextInput
                    mono
                    data-testid="host-input-hostname"
                    value={hostname}
                    onChange={(e) => setHostname(e.target.value)}
                    placeholder="10.0.0.1"
                  />
                </Field>
                <Field label="端口">
                  <TextInput
                    mono
                    data-testid="host-input-port"
                    value={port}
                    onChange={(e) => setPort(e.target.value)}
                  />
                </Field>
              </div>

              {!isSshConfig && (
                <div className="form-grid">
                  <Field label="分组">
                    <TextInput
                      list="bastion-host-groups"
                      data-testid="host-input-group"
                      value={group}
                      onChange={(e) => setGroup(e.target.value)}
                    />
                    <datalist id="bastion-host-groups">
                      {existingGroups.map((g) => (
                        <option key={g} value={g} />
                      ))}
                    </datalist>
                  </Field>
                  <Field label="颜色">
                    <ColorPicker value={color} onChange={setColor} />
                  </Field>
                </div>
              )}

              {!isEditing && !isDesktop && (
                <Field label="保存位置">
                  <SegmentedControl
                    fullWidth
                    testId="host-target-segment"
                    value={target}
                    onChange={setTarget}
                    options={[
                      { value: "vault", label: "已保存" },
                      { value: "ssh_config", label: "SSH Config" },
                    ]}
                  />
                </Field>
              )}
            </>
          )}

          {section === "auth" && (
            <>
              {!isDesktop && (
                <Field label="方法">
                  <SegmentedControl
                    fullWidth
                    testId="host-auth-method"
                    value={authKind}
                    onChange={setAuthKind}
                    options={[
                      { value: "auto", label: "自动" },
                      { value: "password", label: "密码" },
                      { value: "key", label: "私钥" },
                      { value: "agent", label: "Agent" },
                    ]}
                  />
                </Field>
              )}

              <Field label="用户名">
                <TextInput
                  mono
                  data-testid="host-input-username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder={protocol === "vnc" ? "可选" : protocol === "rdp" ? "Administrator" : ""}
                />
              </Field>

              {protocol === "rdp" && (
                <Field label="域">
                  <TextInput
                    mono
                    data-testid="host-input-domain"
                    value={domain}
                    onChange={(e) => setDomain(e.target.value)}
                    placeholder="可选"
                  />
                </Field>
              )}

              {showPassword && (
                <>
                  <Field label="密码">
                    <PasswordInput
                      data-testid="host-input-password"
                      value={password}
                      onChange={(e) => {
                        setPassword(e.target.value);
                        setClearPassword(false);
                      }}
                      placeholder={initial?.has_saved_password ? "••••••••" : ""}
                    />
                  </Field>

                  <div className="switch-row">
                    <span>记住密码</span>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      {initial?.has_saved_password && !password && (
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => setClearPassword((v) => !v)}
                        >
                          {clearPassword ? "保留已存" : "清除已存"}
                        </Button>
                      )}
                      <Switch
                        checked={rememberPassword}
                        onChange={setRememberPassword}
                        ariaLabel="记住密码"
                      />
                    </div>
                  </div>
                </>
              )}

              {showKeyPicker && (
                <Field label="私钥">
                  <KeyPickerField
                    value={identityFile}
                    onChange={setIdentityFile}
                    localKeys={localKeys}
                    defaultKeyName={name.trim() || hostname.trim()}
                    allowAutoLabel={authKind === "auto"}
                    onKeysChanged={onKeysChanged}
                  />
                </Field>
              )}

              {showPassphrase && (
                <Field label="私钥口令">
                  <PasswordInput
                    data-testid="host-input-passphrase"
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                  />
                </Field>
              )}
            </>
          )}

          {section === "advanced" && (
            <>
              <Field label="跳板机">
                <div className="jump-row">
                  <select
                    className="ui-select"
                    data-testid="host-jump-select"
                    value={showCustomJumpInput ? "__custom__" : proxyJump}
                    onChange={(e) => {
                      const v = e.target.value;
                      if (v === "__custom__") {
                        setCustomJumpMode(true);
                      } else {
                        setCustomJumpMode(false);
                        setProxyJump(v);
                      }
                    }}
                  >
                    <option value="">无</option>
                    {jumpCandidates.map((h) => (
                      <option key={h.id} value={h.name}>
                        {h.name} · {h.hostname}
                      </option>
                    ))}
                    <option value="__custom__">自定义</option>
                  </select>
                  {showCustomJumpInput && (
                    <TextInput
                      mono
                      value={proxyJump}
                      onChange={(e) => setProxyJump(e.target.value)}
                      placeholder="user@bastion:22"
                    />
                  )}
                </div>
              </Field>

              {isDesktop ? (
                <Field label="画面分辨率">
                  <select
                    className="ui-select"
                    data-testid="host-resolution-select"
                    value={resolution}
                    onChange={(e) => setResolution(e.target.value)}
                  >
                    <option value="">自适应</option>
                    <option value="1920x1080">1920×1080</option>
                    <option value="1440x900">1440×900</option>
                    <option value="1280x800">1280×800</option>
                    <option value="1280x720">1280×720</option>
                  </select>
                </Field>
              ) : (
                <>
                  <Field label="保活间隔">
                    <TextInput
                      type="number"
                      min={5}
                      max={300}
                      mono
                      value={keepaliveSecs}
                      onChange={(e) => setKeepaliveSecs(e.target.value)}
                    />
                  </Field>

                  <div className="switch-row">
                    <span>转发 SSH Agent</span>
                    <Switch
                      checked={forwardAgent}
                      onChange={setForwardAgent}
                      ariaLabel="转发 SSH Agent"
                      testId="host-forward-agent-switch"
                    />
                  </div>

                  {!isSshConfig && (
                    <Field label="登录后执行">
                      <TextInput
                        mono
                        value={startupCommand}
                        onChange={(e) => setStartupCommand(e.target.value)}
                      />
                    </Field>
                  )}
                </>
              )}
            </>
          )}
        </div>
      </div>
    </Dialog>
  );
}
