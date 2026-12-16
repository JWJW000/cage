import {
  ClipboardPaste,
  Download,
  FileCode2,
  KeyRound,
  Loader2,
  Lock,
  Minus,
  Monitor,
  Plus,
  RefreshCw,
  Save,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  deleteManagedSshKey,
  importSshKeyContent,
  importSshKeyFile,
  isTauriRuntime,
  listMonoFonts,
  pickPrivateKeyFile,
  readSshConfigRaw,
  writeSshConfigRaw,
} from "../api";
import {
  parseIpcError,
  type BastionSettings,
  type CommandSnippet,
  type HostProfile,
  type HostProtocol,
  type LocalSshKeyInfo,
  type MonoFontOption,
  type SessionSummary,
  type SshConfigHostInput,
  type StructuredIpcError,
  type UpdateCheckResult,
  type UpdateProgressEvent,
} from "../types";
import {
  Badge,
  Button,
  ColorPicker,
  ConfirmDialog,
  Dialog,
  Field,
  PasswordInput,
  SegmentedControl,
  Switch,
  TextInput,
} from "./ui";

function basenameOf(path: string): string {
  const parts = path.replace(/\\/g, "/").split("/").filter(Boolean);
  return parts[parts.length - 1] ?? path;
}

function KeyPickerField({
  value,
  onChange,
  localKeys,
  defaultKeyName,
  allowAutoLabel,
  onKeysChanged,
}: {
  value: string;
  onChange: (nextPath: string) => void;
  localKeys: LocalSshKeyInfo[];
  defaultKeyName: string;
  allowAutoLabel: boolean;
  onKeysChanged: () => Promise<void>;
}) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [pasteOpen, setPasteOpen] = useState(false);
  const [pasteName, setPasteName] = useState("");
  const [pasteContent, setPasteContent] = useState("");
  const [importing, setImporting] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const managedKeys = useMemo(() => localKeys.filter((k) => k.managed), [localKeys]);
  const sshDirKeys = useMemo(() => localKeys.filter((k) => !k.managed), [localKeys]);
  const selectedKey = useMemo(
    () => localKeys.find((k) => k.path === value) ?? null,
    [localKeys, value],
  );
  const isCustomPath = Boolean(value && !selectedKey);

  const handleUploadClick = async () => {
    setErrorMsg(null);
    if (isTauriRuntime()) {
      setImporting(true);
      try {
        const picked = await pickPrivateKeyFile();
        if (!picked) return;
        const imported = await importSshKeyFile(picked);
        await onKeysChanged();
        onChange(imported.path);
        setPasteOpen(false);
      } catch (err) {
        setErrorMsg(parseIpcError(err).message);
      } finally {
        setImporting(false);
      }
      return;
    }
    fileInputRef.current?.click();
  };

  const handleBrowserFile = async (file: File | null | undefined) => {
    if (!file) return;
    setErrorMsg(null);
    setImporting(true);
    try {
      const text = await file.text();
      const imported = await importSshKeyContent(file.name, text);
      await onKeysChanged();
      onChange(imported.path);
      setPasteOpen(false);
    } catch (err) {
      setErrorMsg(parseIpcError(err).message);
    } finally {
      setImporting(false);
      if (fileInputRef.current) fileInputRef.current.value = "";
    }
  };

  const handleImportPaste = async () => {
    if (!pasteContent.trim()) return;
    setErrorMsg(null);
    setImporting(true);
    try {
      const suggested = pasteName.trim() || (defaultKeyName ? `${defaultKeyName}.pem` : "imported.pem");
      const imported = await importSshKeyContent(suggested, pasteContent);
      await onKeysChanged();
      onChange(imported.path);
      setPasteContent("");
      setPasteName("");
      setPasteOpen(false);
    } catch (err) {
      setErrorMsg(parseIpcError(err).message);
    } finally {
      setImporting(false);
    }
  };

  return (
    <div
      className={`key-picker${dragOver ? " is-dragover" : ""}`}
      data-testid="host-key-picker"
      onDragOver={(e) => {
        e.preventDefault();
        setDragOver(true);
      }}
      onDragLeave={() => setDragOver(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDragOver(false);
        const f = e.dataTransfer.files?.[0];
        void handleBrowserFile(f);
      }}
    >
      <div className="key-picker-row">
        <select
          className="ui-select key-picker-select"
          data-testid="host-key-select"
          value={value}
          onChange={(e) => {
            setErrorMsg(null);
            onChange(e.target.value);
          }}
        >
          <option value="">{allowAutoLabel ? "自动匹配" : "未选择"}</option>
          {managedKeys.length > 0 && (
            <optgroup label="已导入">
              {managedKeys.map((k) => (
                <option key={k.path} value={k.path}>
                  {k.name} · {k.key_type}
                </option>
              ))}
            </optgroup>
          )}
          {sshDirKeys.length > 0 && (
            <optgroup label="~/.ssh">
              {sshDirKeys.map((k) => (
                <option key={k.path} value={k.path}>
                  {k.name} · {k.key_type}
                </option>
              ))}
            </optgroup>
          )}
          {isCustomPath && <option value={value}>{basenameOf(value)}</option>}
        </select>

        <Button
          variant="secondary"
          size="sm"
          disabled={importing}
          data-testid="host-key-upload-btn"
          title="选择或拖拽私钥文件"
          onClick={() => void handleUploadClick()}
        >
          <Upload size={12} />
          {importing ? "导入中" : "上传"}
        </Button>

        <Button
          variant="ghost"
          size="sm"
          active={pasteOpen}
          data-testid="host-key-paste-btn"
          onClick={() => {
            setErrorMsg(null);
            setPasteOpen((v) => !v);
          }}
        >
          <ClipboardPaste size={12} />
          粘贴
        </Button>

        <input
          ref={fileInputRef}
          type="file"
          data-testid="host-key-file-input"
          style={{ display: "none" }}
          onChange={(e) => void handleBrowserFile(e.target.files?.[0])}
        />
      </div>

      {value && (
        <div className="key-selected-chip" data-testid="host-key-chip" title={value}>
          <span className="key-selected-meta">
            <KeyRound size={12} style={{ color: "var(--accent)" }} />
            <span className="key-selected-name mono">
              {selectedKey ? selectedKey.name : basenameOf(value)}
            </span>
            {selectedKey && <Badge mono>{selectedKey.key_type}</Badge>}
            {(selectedKey?.encrypted || selectedKey?.has_passphrase_hint) && (
              <span title="已加密私钥" style={{ display: "inline-flex", color: "var(--text-muted)" }}>
                <Lock size={11} />
              </span>
            )}
          </span>
          <Button
            variant="ghost"
            size="icon"
            title="清除"
            style={{ width: 20, height: 20 }}
            onClick={() => onChange("")}
          >
            <X size={11} />
          </Button>
        </div>
      )}

      {pasteOpen && (
        <div className="key-paste-panel" data-testid="host-key-paste-panel">
          <TextInput
            mono
            data-testid="host-key-paste-name"
            value={pasteName}
            onChange={(e) => setPasteName(e.target.value)}
            placeholder={defaultKeyName ? `${defaultKeyName}.pem` : "prod.pem"}
          />
          <textarea
            rows={4}
            className="ui-textarea mono"
            data-testid="host-key-paste-content"
            value={pasteContent}
            onChange={(e) => setPasteContent(e.target.value)}
            placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
          />
          <div className="key-paste-actions">
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                setPasteOpen(false);
                setErrorMsg(null);
              }}
            >
              取消
            </Button>
            <Button
              variant="primary"
              size="sm"
              disabled={!pasteContent.trim() || importing}
              data-testid="host-key-paste-submit"
              onClick={() => void handleImportPaste()}
            >
              导入
            </Button>
          </div>
        </div>
      )}

      {errorMsg && (
        <div className="key-error-msg" data-testid="host-key-error">
          {errorMsg}
        </div>
      )}
    </div>
  );
}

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

export function SshConfigEditorModal({
  onSaved,
  onNotify,
  onClose,
}: {
  onSaved: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
  onClose: () => void;
}) {
  const [path, setPath] = useState("~/.ssh/config");
  const [content, setContent] = useState("");
  const [savedContent, setSavedContent] = useState("");
  const [confirmDiscard, setConfirmDiscard] = useState(false);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [savedFlag, setSavedFlag] = useState(false);

  useEffect(() => {
    let active = true;
    void readSshConfigRaw()
      .then((doc) => {
        if (!active) return;
        setPath(doc.path);
        setContent(doc.content);
        setSavedContent(doc.content);
      })
      .catch((err) => onNotify(parseIpcError(err).message, true))
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [onNotify]);

  const handleSave = async () => {
    setSaving(true);
    try {
      await writeSshConfigRaw(content);
      setSavedContent(content);
      await onSaved();
      setSavedFlag(true);
      window.setTimeout(() => setSavedFlag(false), 1200);
    } catch (err) {
      onNotify(parseIpcError(err).message, true);
    } finally {
      setSaving(false);
    }
  };

  const requestClose = () => {
    if (!loading && content !== savedContent) {
      setConfirmDiscard(true);
      return;
    }
    onClose();
  };

  return (
    <>
      <Dialog
        size="lg"
        onClose={requestClose}
        icon={<FileCode2 size={15} style={{ color: "var(--accent)" }} />}
        title={<span className="mono">{path}</span>}
        testId="ssh-config-editor-modal"
        headerRight={
          <Button
            variant="primary"
            size="sm"
            disabled={loading || saving}
            onClick={() => void handleSave()}
          >
            <Save size={13} />
            {saving ? "保存中" : savedFlag ? "已保存" : "保存"}
          </Button>
        }
      >
        <textarea
          className="editor-textarea mono"
          value={content}
          disabled={loading}
          onChange={(e) => setContent(e.target.value)}
          onKeyDown={(e) => {
            if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
              e.preventDefault();
              void handleSave();
            }
          }}
        />
      </Dialog>

      <ConfirmDialog
        open={confirmDiscard}
        title="放弃未保存的更改"
        detail={path}
        confirmLabel="放弃"
        danger
        onConfirm={() => {
          setConfirmDiscard(false);
          onClose();
        }}
        onClose={() => setConfirmDiscard(false)}
      />
    </>
  );
}

export function HostKeyModal({
  error,
  onTrustAndSave,
  onAcceptOnce,
  onCancel,
}: {
  error: StructuredIpcError;
  onTrustAndSave: () => void;
  onAcceptOnce: () => void;
  onCancel: () => void;
}) {
  const isMismatch = error.code === "HOST_KEY_MISMATCH";
  const isTlsCert = error.key_type === "TLS-X509";

  return (
    <Dialog
      onClose={onCancel}
      icon={
        isMismatch ? (
          <ShieldAlert size={16} style={{ color: "var(--red)" }} />
        ) : (
          <ShieldCheck size={16} style={{ color: "var(--amber)" }} />
        )
      }
      title={
        isMismatch
          ? isTlsCert
            ? "证书指纹不匹配"
            : "主机密钥不匹配"
          : isTlsCert
            ? "确认远程证书"
            : "确认主机指纹"
      }
      testId="host-key-modal"
      footer={
        <>
          <Button variant="secondary" onClick={onCancel}>
            {isMismatch ? "关闭" : "取消"}
          </Button>
          {!isMismatch && (
            <>
              <Button variant="secondary" onClick={onAcceptOnce}>
                仅本次
              </Button>
              <Button variant="primary" onClick={onTrustAndSave}>
                信任并连接
              </Button>
            </>
          )}
        </>
      }
    >
      {isMismatch ? (
        <>
          <div className="danger-banner">远端指纹与本地记录不一致，已阻止连接</div>
          <div className="mono" style={{ fontSize: 13, color: "var(--text-secondary)" }}>
            {error.host}:{error.port} · {error.key_type}
          </div>
          <Field label="本地指纹">
            <div className="fingerprint-box mono">{error.expected_fingerprint}</div>
          </Field>
          <Field label="远端指纹">
            <div className="fingerprint-box mono">{error.actual_fingerprint}</div>
          </Field>
        </>
      ) : (
        <>
          <div className="mono" style={{ fontSize: 13, color: "var(--text-secondary)" }}>
            {error.host}:{error.port} · {error.key_type}
          </div>
          <Field label="SHA-256">
            <div className="fingerprint-box mono">{error.fingerprint}</div>
          </Field>
        </>
      )}
    </Dialog>
  );
}

export function AuthPromptModal({
  targetLabel,
  initialUsername,
  initialMethod,
  initialIdentityFile,
  localKeys,
  canSaveKeychain,
  passwordOnly = false,
  allowEmptyUsername = false,
  errorMessage,
  onKeysChanged,
  onSubmit,
  onCancel,
}: {
  targetLabel: string;
  initialUsername: string;
  initialMethod: "password" | "key";
  initialIdentityFile: string;
  localKeys: LocalSshKeyInfo[];
  canSaveKeychain: boolean;
  passwordOnly?: boolean;
  allowEmptyUsername?: boolean;
  errorMessage?: string | null;
  onKeysChanged: () => Promise<void>;
  onSubmit: (payload: {
    username: string;
    method: "password" | "key";
    password: string;
    identityFile: string;
    passphrase: string;
    saveToKeychain: boolean;
  }) => void;
  onCancel: () => void;
}) {
  const [method, setMethod] = useState<"password" | "key">(passwordOnly ? "password" : initialMethod);
  const [username, setUsername] = useState(initialUsername);
  const [password, setPassword] = useState("");
  const [identityFile, setIdentityFile] = useState(initialIdentityFile);
  const [passphrase, setPassphrase] = useState("");
  const [saveKeychain, setSaveKeychain] = useState(canSaveKeychain);

  const effectiveMethod = passwordOnly ? "password" : method;
  const canConnect =
    (allowEmptyUsername || Boolean(username.trim())) &&
    (effectiveMethod === "password" ? Boolean(password) : Boolean(identityFile.trim()));

  const submit = () => {
    if (!canConnect) return;
    onSubmit({
      username: username.trim(),
      method: effectiveMethod,
      password,
      identityFile: identityFile.trim(),
      passphrase,
      saveToKeychain: effectiveMethod === "password" && saveKeychain,
    });
  };

  return (
    <Dialog
      size="sm"
      onClose={onCancel}
      icon={<KeyRound size={14} style={{ color: "var(--accent)" }} />}
      title={`用户身份验证 · ${targetLabel}`}
      testId="auth-prompt-modal"
      footer={
        <>
          <Button variant="secondary" onClick={onCancel}>
            取消
          </Button>
          <Button variant="primary" disabled={!canConnect} onClick={submit}>
            连接
          </Button>
        </>
      }
    >
      {errorMessage && errorMessage !== "请输入登录密码" && (
        <div className="desktop-launch-status" data-testid="auth-prompt-status">
          <span>{errorMessage}</span>
        </div>
      )}

      {!passwordOnly && (
        <Field label="方法">
          <SegmentedControl
            fullWidth
            value={method}
            onChange={setMethod}
            options={[
              { value: "password", label: "密码" },
              { value: "key", label: "私钥" },
            ]}
          />
        </Field>
      )}

      <Field label="用户名">
        <TextInput
          mono
          data-testid="auth-prompt-username"
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          placeholder={allowEmptyUsername ? "可选" : ""}
          onKeyDown={(e) => {
            if (e.key === "Enter") submit();
          }}
        />
      </Field>

      {effectiveMethod === "password" ? (
        <>
          <Field label="密码">
            <PasswordInput
              autoFocus
              data-testid="auth-prompt-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") submit();
              }}
            />
          </Field>
          {canSaveKeychain && (
            <div className="switch-row">
              <span>记住密码</span>
              <Switch checked={saveKeychain} onChange={setSaveKeychain} ariaLabel="记住密码" />
            </div>
          )}
        </>
      ) : (
        <>
          <Field label="私钥">
            <KeyPickerField
              value={identityFile}
              onChange={setIdentityFile}
              localKeys={localKeys}
              defaultKeyName={targetLabel}
              allowAutoLabel={false}
              onKeysChanged={onKeysChanged}
            />
          </Field>
          <Field label="私钥口令">
            <PasswordInput
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") submit();
              }}
            />
          </Field>
        </>
      )}
    </Dialog>
  );
}

export function QuickConnectModal({
  hosts,
  sessions,
  snippets,
  activeSessionId,
  onSelectHost,
  onQuickConnect,
  onSelectSession,
  onOpenLocalShell,
  onRunSnippet,
  onClose,
}: {
  hosts: HostProfile[];
  sessions: SessionSummary[];
  snippets: CommandSnippet[];
  activeSessionId: string | null;
  onSelectHost: (h: HostProfile) => void;
  onQuickConnect: (spec: string) => void;
  onSelectSession: (sid: string) => void;
  onOpenLocalShell: () => void;
  onRunSnippet: (cmd: string) => void;
  onClose: () => void;
}) {
  const [query, setQuery] = useState("");
  const [idx, setIdx] = useState(0);

  const items = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list: Array<{
      id: string;
      title: string;
      right?: string;
      run: () => void;
    }> = [];

    const isPeerId =
      q.startsWith("peer://") || /^\d{3}[\s-]?\d{3}[\s-]?\d{3}$/.test(q);
    if (
      isPeerId ||
      q.includes("@") ||
      q.includes(".") ||
      q.startsWith("rdp://") ||
      q.startsWith("vnc://") ||
      q.startsWith("stream://") ||
      q.startsWith("ssh://")
    ) {
      list.push({
        id: "__quick__",
        title: query.trim(),
        right: isPeerId
          ? "直连设备"
          : q.startsWith("rdp://")
            ? "RDP"
            : q.startsWith("vnc://")
              ? "VNC"
              : q.startsWith("stream://")
                ? "视频流"
                : "直连",
        run: () => onQuickConnect(query.trim()),
      });
    }

    if (!q || "本地终端 local shell".includes(q)) {
      list.push({
        id: "__local__",
        title: "本地终端",
        run: onOpenLocalShell,
      });
    }

    for (const s of sessions) {
      if (!q || s.label.toLowerCase().includes(q) || s.hostname.toLowerCase().includes(q)) {
        list.push({
          id: `sess:${s.session_id}`,
          title: s.label,
          right: "会话",
          run: () => onSelectSession(s.session_id),
        });
      }
    }

    for (const h of hosts) {
      const proto = (h.protocol || "ssh").toLowerCase();
      if (
        !q ||
        h.name.toLowerCase().includes(q) ||
        h.hostname.toLowerCase().includes(q) ||
        h.username.toLowerCase().includes(q) ||
        proto.includes(q) ||
        h.tags.some((t) => t.toLowerCase().includes(q))
      ) {
        const prefix =
          proto === "stream"
            ? "视频流 · "
            : proto === "rdp"
              ? "RDP · "
              : proto === "vnc"
                ? "VNC · "
                : "";
        const target = h.username ? `${h.username}@${h.hostname}` : h.hostname;
        list.push({
          id: `host:${h.id}`,
          title: h.name,
          right: `${prefix}${target}`,
          run: () => onSelectHost(h),
        });
      }
    }

    if (activeSessionId) {
      for (const sn of snippets) {
        if (!q || sn.name.toLowerCase().includes(q) || sn.command.toLowerCase().includes(q)) {
          list.push({
            id: `snip:${sn.id}`,
            title: sn.name,
            right: "片段",
            run: () => onRunSnippet(sn.command),
          });
        }
      }
    }
    return list.slice(0, 12);
  }, [
    query,
    hosts,
    sessions,
    snippets,
    activeSessionId,
    onQuickConnect,
    onOpenLocalShell,
    onSelectSession,
    onSelectHost,
    onRunSnippet,
  ]);

  const backdropPressedRef = useRef(false);

  useEffect(() => {
    setIdx(0);
  }, [query]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  return (
    <div
      className="ui-backdrop"
      onMouseDown={(e) => {
        backdropPressedRef.current = e.target === e.currentTarget;
      }}
      onClick={(e) => {
        if (backdropPressedRef.current && e.target === e.currentTarget) onClose();
        backdropPressedRef.current = false;
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="快速连接"
        className="palette-card"
        data-testid="quick-connect-palette"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="palette-input-wrap">
          <Search size={16} style={{ color: "var(--text-muted)" }} />
          <input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜索或输入 user@host"
            onKeyDown={(e) => {
              if (e.key === "Escape") onClose();
              else if (e.key === "ArrowDown") {
                e.preventDefault();
                setIdx((i) => (items.length ? (i + 1) % items.length : 0));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setIdx((i) => (items.length ? (i - 1 + items.length) % items.length : 0));
              } else if (e.key === "Enter" && items[idx]) {
                e.preventDefault();
                items[idx].run();
                onClose();
              }
            }}
          />
        </div>
        <div className="palette-list" role="listbox" aria-label="匹配结果">
          {items.length === 0 ? (
            <div style={{ padding: 20, textAlign: "center", color: "var(--text-muted)" }}>
              无匹配项
            </div>
          ) : (
            items.map((item, i) => (
              <button
                key={item.id}
                type="button"
                role="option"
                aria-selected={i === idx}
                className={`palette-item${i === idx ? " selected" : ""}`}
                onMouseEnter={() => setIdx(i)}
                onClick={() => {
                  item.run();
                  onClose();
                }}
              >
                <span style={{ fontWeight: 500, display: "inline-flex", alignItems: "center", gap: 8 }}>
                  <Terminal size={14} style={{ color: "var(--accent)", flexShrink: 0 }} />
                  {item.title}
                </span>
                {item.right && (
                  <span className="mono" style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                    {item.right}
                  </span>
                )}
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}

export function SettingsModal({
  settings,
  localKeys,
  sshAgentAvailable,
  appVersion,
  updateInfo,
  updateProgress,
  checkingUpdate,
  installingUpdate,
  updateError,
  onCheckUpdates,
  onInstallUpdate,
  onSave,
  onKeysChanged,
  onNotify,
  onClose,
}: {
  settings: BastionSettings;
  localKeys: LocalSshKeyInfo[];
  sshAgentAvailable: boolean;
  appVersion: string;
  updateInfo: UpdateCheckResult | null;
  updateProgress: UpdateProgressEvent | null;
  checkingUpdate: boolean;
  installingUpdate: boolean;
  updateError: string | null;
  onCheckUpdates: () => Promise<void>;
  onInstallUpdate: () => Promise<void>;
  onSave: (next: BastionSettings) => Promise<void>;
  onKeysChanged: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
  onClose: () => void;
}) {
  const [draft, setDraft] = useState<BastionSettings>(settings);
  const [section, setSection] = useState<"appearance" | "security" | "updates">(
    updateInfo?.available ? "updates" : "appearance",
  );
  const [monoFonts, setMonoFonts] = useState<MonoFontOption[]>([]);
  const [customFontMode, setCustomFontMode] = useState(false);
  const fileRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    let alive = true;
    void listMonoFonts()
      .then((list) => {
        if (alive) setMonoFonts(list);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, []);

  const matchedFontOption = useMemo(() => {
    const cur = (draft.terminal_font_family || "").trim();
    const exact = monoFonts.find((f) => f.value === cur);
    if (exact) return exact.value;
    const firstFamily = cur.split(",")[0]?.replace(/['"]/g, "").trim().toLowerCase() ?? "";
    const byName = monoFonts.find(
      (f) => f.label.toLowerCase() === firstFamily || (firstFamily === "ui-monospace" && f.label === "SF Mono"),
    );
    return byName ? byName.value : null;
  }, [draft.terminal_font_family, monoFonts]);

  const showCustomFontInput =
    customFontMode || (monoFonts.length > 0 && Boolean(draft.terminal_font_family) && !matchedFontOption);

  const lineHeightBucket =
    (draft.terminal_line_height ?? 1.32) <= 1.25
      ? "1.2"
      : (draft.terminal_line_height ?? 1.32) >= 1.48
        ? "1.55"
        : "1.32";

  const updatePct =
    updateProgress && updateProgress.total_bytes && updateProgress.total_bytes > 0
      ? Math.min(
          100,
          Math.round((updateProgress.downloaded_bytes / updateProgress.total_bytes) * 100),
        )
      : null;

  const saveTimerRef = useRef<number | null>(null);
  const pendingSaveRef = useRef<BastionSettings | null>(null);
  const onSaveRef = useRef(onSave);
  onSaveRef.current = onSave;

  useEffect(() => {
    return () => {
      if (saveTimerRef.current !== null) {
        window.clearTimeout(saveTimerRef.current);
        saveTimerRef.current = null;
        if (pendingSaveRef.current) {
          void onSaveRef.current(pendingSaveRef.current);
          pendingSaveRef.current = null;
        }
      }
    };
  }, []);

  const apply = (patch: Partial<BastionSettings>, debounceMs = 0) => {
    const next = { ...draft, ...patch };
    setDraft(next);
    if (saveTimerRef.current !== null) {
      window.clearTimeout(saveTimerRef.current);
      saveTimerRef.current = null;
    }
    if (debounceMs > 0) {
      pendingSaveRef.current = next;
      saveTimerRef.current = window.setTimeout(() => {
        saveTimerRef.current = null;
        pendingSaveRef.current = null;
        void onSaveRef.current(next);
      }, debounceMs);
    } else {
      pendingSaveRef.current = null;
      void onSaveRef.current(next);
    }
  };

  const handleImportKey = async () => {
    if (isTauriRuntime()) {
      try {
        const picked = await pickPrivateKeyFile();
        if (!picked) return;
        await importSshKeyFile(picked);
        await onKeysChanged();
      } catch (err) {
        onNotify(parseIpcError(err).message, true);
      }
      return;
    }
    fileRef.current?.click();
  };

  const handleDeleteKey = async (path: string) => {
    try {
      await deleteManagedSshKey(path);
      await onKeysChanged();
    } catch (err) {
      onNotify(parseIpcError(err).message, true);
    }
  };

  return (
    <Dialog
      size="wide"
      flushBody
      onClose={onClose}
      title="偏好设置"
      testId="settings-modal"
      footer={
        <Button variant="primary" onClick={onClose}>
          完成
        </Button>
      }
    >
      <div className="props-split">
        <nav className="props-sidebar">
          <button
            type="button"
            data-testid="settings-tab-appearance"
            className={`props-nav-item${section === "appearance" ? " active" : ""}`}
            onClick={() => setSection("appearance")}
          >
            <span className="props-nav-label">
              <SlidersHorizontal size={13} />
              <span>外观与终端</span>
            </span>
          </button>
          <button
            type="button"
            data-testid="settings-tab-security"
            className={`props-nav-item${section === "security" ? " active" : ""}`}
            onClick={() => setSection("security")}
          >
            <span className="props-nav-label">
              <KeyRound size={13} />
              <span>安全与密钥</span>
            </span>
          </button>
          <button
            type="button"
            data-testid="settings-tab-updates"
            className={`props-nav-item${section === "updates" ? " active" : ""}`}
            onClick={() => setSection("updates")}
          >
            <span className="props-nav-label">
              <RefreshCw size={13} />
              <span>软件更新</span>
            </span>
            {updateInfo?.available && (
              <span
                style={{
                  width: 6,
                  height: 6,
                  borderRadius: "50%",
                  background: "var(--accent)",
                  flexShrink: 0,
                }}
              />
            )}
          </button>
        </nav>

        <div className="props-content">
          {section === "appearance" && (
            <>
              <Field label="外观">
                <SegmentedControl
                  fullWidth
                  testId="settings-theme-segment"
                  value={draft.theme === "light" ? "light" : "dark"}
                  onChange={(theme) => {
                    const terminal_theme =
                      theme === "light" &&
                      (draft.terminal_theme === "tokyo-night" || draft.terminal_theme === "graphite")
                        ? "porcelain"
                        : theme === "dark" && draft.terminal_theme === "porcelain"
                          ? "tokyo-night"
                          : draft.terminal_theme;
                    apply({ theme, terminal_theme });
                  }}
                  options={[
                    { value: "dark", label: "深色" },
                    { value: "light", label: "浅色" },
                  ]}
                />
              </Field>

              <Field label="终端配色">
                <div className="theme-swatch-grid">
                  {[
                    {
                      value: "tokyo-night",
                      label: "Tokyo Night",
                      bg: "#1a1b26",
                      fg: "#c0caf5",
                      accent: "#9ece6a",
                      blue: "#7aa2f7",
                    },
                    {
                      value: "graphite",
                      label: "Graphite",
                      bg: "#0a0b0e",
                      fg: "#eceef2",
                      accent: "#30d158",
                      blue: "#409cff",
                    },
                    {
                      value: "porcelain",
                      label: "Porcelain",
                      bg: "#ffffff",
                      fg: "#141416",
                      accent: "#15803d",
                      blue: "#2563eb",
                    },
                    {
                      value: "nord",
                      label: "Nord",
                      bg: "#242933",
                      fg: "#e5e9f0",
                      accent: "#a3be8c",
                      blue: "#88c0d0",
                    },
                  ].map((t) => {
                    const active = draft.terminal_theme === t.value;
                    return (
                      <button
                        key={t.value}
                        type="button"
                        className={`theme-swatch-card${active ? " is-active" : ""}`}
                        onClick={() => apply({ terminal_theme: t.value })}
                      >
                        <span
                          className="theme-swatch-preview"
                          style={{ background: t.bg, color: t.fg }}
                        >
                          <span className="theme-swatch-line">
                            <span className="theme-swatch-bar" style={{ background: t.accent, width: "36%" }} />
                            <span className="theme-swatch-bar" style={{ background: t.blue, width: "28%" }} />
                          </span>
                          <span className="theme-swatch-line">
                            <span
                              className="theme-swatch-bar"
                              style={{ background: t.fg, opacity: 0.45, width: "68%" }}
                            />
                          </span>
                        </span>
                        <span className="theme-swatch-name">{t.label}</span>
                      </button>
                    );
                  })}
                </div>
              </Field>

              <div className="form-grid">
                <Field label="字号">
                  <div className="ui-stepper">
                    <button
                      type="button"
                      className="ui-stepper-btn"
                      title="减小字号"
                      disabled={(draft.terminal_font_size || 14) <= 10}
                      onClick={() =>
                        apply({
                          terminal_font_size: Math.max(10, (draft.terminal_font_size || 14) - 1),
                        })
                      }
                    >
                      <Minus size={12} />
                    </button>
                    <span className="ui-stepper-val mono">{draft.terminal_font_size || 14} px</span>
                    <button
                      type="button"
                      className="ui-stepper-btn"
                      title="增大字号"
                      disabled={(draft.terminal_font_size || 14) >= 24}
                      onClick={() =>
                        apply({
                          terminal_font_size: Math.min(24, (draft.terminal_font_size || 14) + 1),
                        })
                      }
                    >
                      <Plus size={12} />
                    </button>
                  </div>
                </Field>
                <Field label="行高">
                  <SegmentedControl
                    fullWidth
                    value={lineHeightBucket}
                    onChange={(v) => apply({ terminal_line_height: Number(v) })}
                    options={[
                      { value: "1.2", label: "紧凑" },
                      { value: "1.32", label: "标准" },
                      { value: "1.55", label: "宽松" },
                    ]}
                  />
                </Field>
                <Field label="光标" full>
                  <SegmentedControl
                    fullWidth
                    value={draft.cursor_style}
                    onChange={(cursor_style) => apply({ cursor_style })}
                    options={[
                      { value: "bar", label: "竖线" },
                      { value: "block", label: "方块" },
                      { value: "underline", label: "下划线" },
                    ]}
                  />
                </Field>
                <Field label="字体" full>
                  <div className="jump-row">
                    <select
                      className="ui-select"
                      data-testid="settings-font-select"
                      value={showCustomFontInput ? "__custom__" : (matchedFontOption ?? "")}
                      onChange={(e) => {
                        const v = e.target.value;
                        if (v === "__custom__") {
                          setCustomFontMode(true);
                        } else {
                          setCustomFontMode(false);
                          apply({ terminal_font_family: v });
                        }
                      }}
                    >
                      {monoFonts.map((f) => (
                        <option key={f.label} value={f.value}>
                          {f.label}
                        </option>
                      ))}
                      <option value="__custom__">自定义</option>
                    </select>
                    {showCustomFontInput && (
                      <TextInput
                        mono
                        value={draft.terminal_font_family}
                        onChange={(e) => apply({ terminal_font_family: e.target.value }, 300)}
                        placeholder="JetBrainsMono Nerd Font, ui-monospace"
                      />
                    )}
                  </div>
                </Field>
              </div>
            </>
          )}

          {section === "security" && (
            <>
              <div className="switch-row">
                <span>严格校验主机指纹</span>
                <Switch
                  checked={draft.strict_host_key}
                  onChange={(strict_host_key) => apply({ strict_host_key })}
                  ariaLabel="严格校验主机指纹"
                />
              </div>

              <div style={{ borderTop: "1px solid var(--border)", paddingTop: 12 }}>
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    marginBottom: 8,
                    gap: 8,
                  }}
                >
                  <span style={{ fontWeight: 600 }}>本地密钥 · {localKeys.length}</span>
                  <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                    <Badge tone={sshAgentAvailable ? "success" : "neutral"}>
                      SSH Agent · {sshAgentAvailable ? "已连接" : "未运行"}
                    </Badge>
                    <Button variant="secondary" size="sm" onClick={() => void handleImportKey()}>
                      <Upload size={12} />
                      导入
                    </Button>
                    <input
                      ref={fileRef}
                      type="file"
                      style={{ display: "none" }}
                      onChange={(e) => {
                        const f = e.target.files?.[0];
                        if (!f) return;
                        void f
                          .text()
                          .then((text) => importSshKeyContent(f.name, text))
                          .then(() => onKeysChanged())
                          .catch((err) => onNotify(parseIpcError(err).message, true));
                        e.target.value = "";
                      }}
                    />
                  </div>
                </div>
                {localKeys.map((k) => (
                  <div
                    key={k.path}
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      padding: "6px 0",
                      borderBottom: "1px solid var(--border)",
                      gap: 8,
                    }}
                  >
                    <span
                      className="mono"
                      title={k.path}
                      style={{
                        fontWeight: 500,
                        fontSize: 13,
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 6,
                        minWidth: 0,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                      }}
                    >
                      {k.name}
                      {(k.encrypted || k.has_passphrase_hint) && (
                        <Lock size={11} style={{ color: "var(--text-muted)" }} />
                      )}
                    </span>
                    <div style={{ display: "flex", alignItems: "center", gap: 5, flexShrink: 0 }}>
                      <Badge mono>{k.key_type}</Badge>
                      {k.managed && (
                        <Button
                          variant="ghost"
                          size="icon"
                          title="删除"
                          onClick={() => void handleDeleteKey(k.path)}
                        >
                          <Trash2 size={12} />
                        </Button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}

          {section === "updates" && (
            <>
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  gap: 8,
                }}
              >
                <span style={{ fontWeight: 600 }}>当前版本 · v{appVersion}</span>
                <Button
                  variant="secondary"
                  size="sm"
                  data-testid="check-updates-btn"
                  disabled={checkingUpdate || installingUpdate}
                  onClick={() => void onCheckUpdates()}
                >
                  <RefreshCw size={12} />
                  {checkingUpdate ? "检查中" : "检查更新"}
                </Button>
              </div>

              <div className="switch-row">
                <span>启动时检查更新</span>
                <Switch
                  checked={Boolean(draft.auto_check_updates)}
                  onChange={(auto_check_updates) => apply({ auto_check_updates })}
                  ariaLabel="启动时检查更新"
                />
              </div>

              {updateError && (
                <div className="update-status-line is-error" data-testid="update-error">
                  {updateError}
                </div>
              )}

              {!updateError && updateInfo && !updateInfo.available && (
                <div className="update-status-line" data-testid="update-up-to-date">
                  已是最新版本
                </div>
              )}

              {updateInfo?.available && (
                <div className="update-card" data-testid="update-available-card">
                  <div className="update-card-head">
                    <span style={{ fontWeight: 500 }}>新版本 · v{updateInfo.version}</span>
                    <Button
                      variant="primary"
                      size="sm"
                      data-testid="install-update-btn"
                      disabled={installingUpdate}
                      onClick={() => void onInstallUpdate()}
                    >
                      <Download size={12} />
                      {installingUpdate
                        ? updateProgress?.phase === "installing"
                          ? "安装中"
                          : "下载中"
                        : "更新并重启"}
                    </Button>
                  </div>
                  {updateInfo.notes && <div className="update-notes">{updateInfo.notes}</div>}
                  {installingUpdate && (
                    <div>
                      <div
                        className="mono"
                        style={{
                          display: "flex",
                          justifyContent: "space-between",
                          fontSize: 12,
                          color: "var(--text-secondary)",
                        }}
                      >
                        <span>
                          {updateProgress?.phase === "installing"
                            ? "正在安装"
                            : updateProgress?.phase === "ready"
                              ? "准备重启"
                              : "正在下载"}
                        </span>
                        {updatePct != null && <span>{updatePct}%</span>}
                      </div>
                      <div className="progress-track">
                        <div
                          className="progress-fill"
                          style={{
                            width: `${updatePct ?? (updateProgress?.phase === "installing" ? 100 : 18)}%`,
                          }}
                        />
                      </div>
                    </div>
                  )}
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </Dialog>
  );
}
