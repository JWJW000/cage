import { FileCode2, KeyRound, Save, Search, ShieldAlert, ShieldCheck, Terminal } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { readSshConfigRaw, writeSshConfigRaw } from "../api";
import type {
  BastionSettings,
  CommandSnippet,
  HostProfile,
  LocalSshKeyInfo,
  SessionSummary,
  SshConfigHostInput,
  StructuredIpcError,
} from "../types";
import {
  Badge,
  Button,
  ColorPicker,
  Dialog,
  Field,
  SegmentedControl,
  Switch,
  TextInput,
} from "./ui";

export function HostModal({
  initial,
  defaultTarget = "vault",
  defaultUser,
  localKeys,
  onSaveVault,
  onSaveSshConfig,
  onClose,
}: {
  initial: HostProfile | null;
  defaultTarget?: "vault" | "ssh_config";
  defaultUser: string;
  localKeys: LocalSshKeyInfo[];
  onSaveVault: (host: HostProfile, password: string | null, clearPassword: boolean) => Promise<void>;
  onSaveSshConfig: (input: SshConfigHostInput) => Promise<void>;
  onClose: () => void;
}) {
  const isEditing = Boolean(initial);
  const [target, setTarget] = useState<"vault" | "ssh_config">(
    initial?.source === "ssh_config" ? "ssh_config" : defaultTarget,
  );
  const [name, setName] = useState(initial?.name ?? "");
  const [group, setGroup] = useState(initial?.group ?? "默认");
  const [hostname, setHostname] = useState(initial?.hostname ?? "");
  const [port, setPort] = useState(String(initial?.port ?? 22));
  const [username, setUsername] = useState(initial?.username ?? defaultUser);
  const [authKind, setAuthKind] = useState(initial?.auth_kind ?? "auto");
  const [identityFile, setIdentityFile] = useState(initial?.identity_file ?? "");
  const [proxyJump, setProxyJump] = useState(initial?.proxy_jump ?? "");
  const [startupCommand, setStartupCommand] = useState(initial?.startup_command ?? "");
  const [color, setColor] = useState(initial?.color ?? "blue");
  const [password, setPassword] = useState("");
  const [clearPassword, setClearPassword] = useState(false);
  const [saving, setSaving] = useState(false);

  const isSshConfig = target === "ssh_config";

  const handleSubmit = async () => {
    if (!hostname.trim()) return;
    setSaving(true);
    try {
      const parsedPort = Number.parseInt(port, 10);
      const effectivePort = Number.isNaN(parsedPort) ? 22 : parsedPort;
      if (isSshConfig) {
        const alias = (name.trim() || hostname.trim()).replace(/\s+/g, "-");
        await onSaveSshConfig({
          original_alias: initial?.source === "ssh_config" ? initial.name : null,
          config_file: initial?.config_file ?? null,
          alias,
          hostname: hostname.trim(),
          port: effectivePort,
          username: username.trim() || defaultUser,
          identity_file: identityFile.trim() || null,
          proxy_jump: proxyJump.trim() || null,
          keepalive_secs: initial?.keepalive_secs ?? 20,
        });
      } else {
        const profile: HostProfile = {
          id: initial?.id ?? `host-${Date.now()}`,
          name: name.trim() || hostname.trim(),
          hostname: hostname.trim(),
          port: effectivePort,
          username: username.trim() || defaultUser,
          auth_kind: authKind,
          identity_file: identityFile.trim() || null,
          proxy_jump: proxyJump.trim() || null,
          group: group.trim() || "默认",
          tags: initial?.tags ?? [],
          color,
          startup_command: startupCommand.trim() || null,
          keepalive_secs: initial?.keepalive_secs ?? 20,
          source: "vault",
          config_file: null,
          last_connected_at: initial?.last_connected_at ?? null,
          has_saved_password: initial?.has_saved_password ?? false,
        };
        await onSaveVault(profile, password ? password : null, clearPassword);
      }
      onClose();
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog
      onClose={onClose}
      title={isEditing ? (isSshConfig ? "编辑 SSH Config" : "编辑主机") : "新建主机"}
      testId="host-modal"
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            取消
          </Button>
          <Button
            variant="primary"
            disabled={!hostname.trim() || (isSshConfig && !name.trim() && !hostname.trim()) || saving}
            onClick={() => void handleSubmit()}
          >
            {saving ? "保存中" : "保存"}
          </Button>
        </>
      }
    >
      {!isEditing && (
        <SegmentedControl
          fullWidth
          testId="host-target-segment"
          value={target}
          onChange={setTarget}
          options={[
            { value: "vault", label: "本地主机" },
            { value: "ssh_config", label: "SSH Config" },
          ]}
        />
      )}

      <div className="form-grid">
        <Field label={isSshConfig ? "别名" : "名称"} full={isSshConfig}>
          <TextInput
            autoFocus
            mono={isSshConfig}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="prod-api"
          />
        </Field>

        {!isSshConfig && (
          <Field label="分组">
            <TextInput value={group} onChange={(e) => setGroup(e.target.value)} />
          </Field>
        )}

        <Field label="地址">
          <TextInput
            mono
            value={hostname}
            onChange={(e) => setHostname(e.target.value)}
            placeholder="10.0.0.1"
          />
        </Field>

        <Field label="端口">
          <TextInput mono value={port} onChange={(e) => setPort(e.target.value)} />
        </Field>

        <Field label="用户">
          <TextInput mono value={username} onChange={(e) => setUsername(e.target.value)} />
        </Field>

        <Field label="跳板机">
          <TextInput mono value={proxyJump} onChange={(e) => setProxyJump(e.target.value)} />
        </Field>

        {!isSshConfig && (
          <Field label="认证" full>
            <SegmentedControl
              fullWidth
              value={authKind}
              onChange={setAuthKind}
              options={[
                { value: "auto", label: "自动" },
                { value: "key", label: "私钥" },
                { value: "agent", label: "Agent" },
                { value: "password", label: "密码" },
              ]}
            />
          </Field>
        )}

        <Field label="私钥" full>
          <TextInput
            mono
            list="bastion-local-keys"
            value={identityFile}
            onChange={(e) => setIdentityFile(e.target.value)}
            placeholder="~/.ssh/id_ed25519"
          />
          <datalist id="bastion-local-keys">
            {localKeys.map((k) => (
              <option key={k.path} value={k.path} />
            ))}
          </datalist>
        </Field>

        {!isSshConfig && (
          <>
            <Field label="密码" full>
              <TextInput
                type="password"
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  setClearPassword(false);
                }}
                placeholder={initial?.has_saved_password ? "••••••••" : ""}
              />
              {initial?.has_saved_password && !password && (
                <Button
                  variant="ghost"
                  size="sm"
                  style={{ alignSelf: "flex-start", paddingLeft: 0 }}
                  onClick={() => setClearPassword((v) => !v)}
                >
                  {clearPassword ? "保留已存密码" : "清除已存密码"}
                </Button>
              )}
            </Field>

            <Field label="启动命令">
              <TextInput
                mono
                value={startupCommand}
                onChange={(e) => setStartupCommand(e.target.value)}
              />
            </Field>

            <Field label="颜色">
              <ColorPicker value={color} onChange={setColor} />
            </Field>
          </>
        )}
      </div>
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
      })
      .catch((err) => onNotify(String(err), true))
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
      await onSaved();
      setSavedFlag(true);
      window.setTimeout(() => setSavedFlag(false), 1200);
    } catch (err) {
      onNotify(String(err), true);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog
      size="lg"
      onClose={onClose}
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
      title={isMismatch ? "主机密钥不匹配" : "确认主机指纹"}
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
  canSaveKeychain,
  onSubmit,
  onCancel,
}: {
  targetLabel: string;
  canSaveKeychain: boolean;
  onSubmit: (password: string, passphrase: string, saveToKeychain: boolean) => void;
  onCancel: () => void;
}) {
  const [password, setPassword] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [saveKeychain, setSaveKeychain] = useState(canSaveKeychain);

  return (
    <Dialog
      size="sm"
      onClose={onCancel}
      icon={<KeyRound size={15} style={{ color: "var(--accent)" }} />}
      title={targetLabel}
      testId="auth-prompt-modal"
      footer={
        <>
          <Button variant="secondary" onClick={onCancel}>
            取消
          </Button>
          <Button
            variant="primary"
            disabled={!password && !passphrase}
            onClick={() => onSubmit(password, passphrase, saveKeychain)}
          >
            连接
          </Button>
        </>
      }
    >
      <Field label="密码">
        <TextInput
          autoFocus
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") onSubmit(password, passphrase, saveKeychain);
          }}
        />
      </Field>
      <Field label="私钥口令">
        <TextInput
          type="password"
          value={passphrase}
          onChange={(e) => setPassphrase(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") onSubmit(password, passphrase, saveKeychain);
          }}
        />
      </Field>
      {canSaveKeychain && (
        <div className="switch-row">
          <span>保存到钥匙串</span>
          <Switch checked={saveKeychain} onChange={setSaveKeychain} ariaLabel="保存到钥匙串" />
        </div>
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

    if (q.includes("@") || q.includes(".")) {
      list.push({
        id: "__quick__",
        title: query.trim(),
        right: "直连",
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
      if (
        !q ||
        h.name.toLowerCase().includes(q) ||
        h.hostname.toLowerCase().includes(q) ||
        h.username.toLowerCase().includes(q)
      ) {
        list.push({
          id: `host:${h.id}`,
          title: h.name,
          right: `${h.username}@${h.hostname}`,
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

  useEffect(() => {
    setIdx(0);
  }, [query]);

  return (
    <div className="ui-backdrop" onClick={onClose}>
      <div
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
        <div className="palette-list">
          {items.length === 0 ? (
            <div style={{ padding: 20, textAlign: "center", color: "var(--text-muted)" }}>
              无匹配项
            </div>
          ) : (
            items.map((item, i) => (
              <button
                key={item.id}
                type="button"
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
  onSave,
  onClose,
}: {
  settings: BastionSettings;
  localKeys: LocalSshKeyInfo[];
  sshAgentAvailable: boolean;
  onSave: (next: BastionSettings) => Promise<void>;
  onClose: () => void;
}) {
  const [draft, setDraft] = useState<BastionSettings>(settings);

  const apply = (patch: Partial<BastionSettings>) => {
    const next = { ...draft, ...patch };
    setDraft(next);
    void onSave(next);
  };

  return (
    <Dialog
      onClose={onClose}
      title="偏好设置"
      testId="settings-modal"
      footer={
        <Button variant="primary" onClick={onClose}>
          完成
        </Button>
      }
    >
      <Field label="外观">
        <SegmentedControl
          fullWidth
          testId="settings-theme-segment"
          value={draft.theme === "light" ? "light" : "dark"}
          onChange={(theme) => {
            const terminal_theme =
              theme === "light" && draft.terminal_theme === "graphite"
                ? "porcelain"
                : theme === "dark" && draft.terminal_theme === "porcelain"
                  ? "graphite"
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
        <SegmentedControl
          fullWidth
          value={draft.terminal_theme}
          onChange={(terminal_theme) => apply({ terminal_theme })}
          options={[
            { value: "graphite", label: "Graphite" },
            { value: "porcelain", label: "Porcelain" },
            { value: "tokyo-night", label: "Tokyo Night" },
            { value: "nord", label: "Nord" },
          ]}
        />
      </Field>

      <div className="form-grid">
        <Field label="字号">
          <TextInput
            type="number"
            min={10}
            max={22}
            mono
            value={draft.terminal_font_size}
            onChange={(e) =>
              apply({
                terminal_font_size: Math.max(10, Math.min(22, Number(e.target.value) || 13)),
              })
            }
          />
        </Field>
        <Field label="光标">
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
          <TextInput
            mono
            value={draft.terminal_font_family}
            onChange={(e) => apply({ terminal_font_family: e.target.value })}
          />
        </Field>
      </div>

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
          }}
        >
          <span style={{ fontWeight: 600 }}>本地密钥 · {localKeys.length}</span>
          <Badge tone={sshAgentAvailable ? "success" : "neutral"}>
            SSH Agent · {sshAgentAvailable ? "已连接" : "未运行"}
          </Badge>
        </div>
        {localKeys.map((k) => (
          <div
            key={k.path}
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              padding: "7px 0",
              borderBottom: "1px solid var(--border)",
              gap: 8,
            }}
          >
            <span className="mono" style={{ fontWeight: 500, fontSize: 13 }}>
              {k.name}
            </span>
            <Badge mono>{k.key_type}</Badge>
          </div>
        ))}
      </div>
    </Dialog>
  );
}
