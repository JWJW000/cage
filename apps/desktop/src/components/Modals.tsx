import { KeyRound, Search, ShieldAlert, ShieldCheck, Terminal, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import type {
  BastionSettings,
  CommandSnippet,
  HostProfile,
  LocalSshKeyInfo,
  SessionSummary,
  StructuredIpcError,
} from "../types";

const COLORS = ["blue", "green", "amber", "purple", "cyan", "red"];

export function HostModal({
  initial,
  defaultUser,
  localKeys,
  onSave,
  onClose,
}: {
  initial: HostProfile | null;
  defaultUser: string;
  localKeys: LocalSshKeyInfo[];
  onSave: (host: HostProfile, password: string | null, clearPassword: boolean) => Promise<void>;
  onClose: () => void;
}) {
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

  const handleSubmit = async () => {
    if (!hostname.trim()) return;
    setSaving(true);
    try {
      const parsedPort = Number.parseInt(port, 10);
      const profile: HostProfile = {
        id: initial?.id ?? `host-${Date.now()}`,
        name: name.trim() || hostname.trim(),
        hostname: hostname.trim(),
        port: Number.isNaN(parsedPort) ? 22 : parsedPort,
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
        last_connected_at: initial?.last_connected_at ?? null,
        has_saved_password: initial?.has_saved_password ?? false,
      };
      await onSave(profile, password ? password : null, clearPassword);
      onClose();
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" data-testid="host-modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <span>{initial ? "编辑主机" : "新建主机"}</span>
          <button className="btn btn-ghost btn-icon btn-sm" onClick={onClose}>
            <X size={15} />
          </button>
        </div>
        <div className="modal-body">
          <div className="form-grid">
            <div className="field">
              <label>名称</label>
              <input
                autoFocus
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="prod-api"
              />
            </div>
            <div className="field">
              <label>分组</label>
              <input value={group} onChange={(e) => setGroup(e.target.value)} />
            </div>
            <div className="field">
              <label>地址</label>
              <input
                className="mono"
                value={hostname}
                onChange={(e) => setHostname(e.target.value)}
                placeholder="10.0.0.1"
              />
            </div>
            <div className="field">
              <label>端口</label>
              <input className="mono" value={port} onChange={(e) => setPort(e.target.value)} />
            </div>
            <div className="field">
              <label>用户</label>
              <input
                className="mono"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
              />
            </div>
            <div className="field">
              <label>认证</label>
              <select value={authKind} onChange={(e) => setAuthKind(e.target.value)}>
                <option value="auto">自动</option>
                <option value="key">私钥</option>
                <option value="agent">SSH Agent</option>
                <option value="password">密码</option>
              </select>
            </div>
            <div className="field full">
              <label>私钥</label>
              <input
                className="mono"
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
            </div>
            <div className="field full">
              <label>密码</label>
              <input
                type="password"
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  setClearPassword(false);
                }}
                placeholder={initial?.has_saved_password ? "••••••••" : ""}
              />
              {initial?.has_saved_password && !password && (
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  style={{ alignSelf: "flex-start", paddingLeft: 0 }}
                  onClick={() => setClearPassword((v) => !v)}
                >
                  {clearPassword ? "保留已存密码" : "清除已存密码"}
                </button>
              )}
            </div>
            <div className="field">
              <label>跳板机</label>
              <input
                className="mono"
                value={proxyJump}
                onChange={(e) => setProxyJump(e.target.value)}
              />
            </div>
            <div className="field">
              <label>颜色</label>
              <div style={{ display: "flex", gap: 8, paddingTop: 7 }}>
                {COLORS.map((c) => (
                  <button
                    key={c}
                    type="button"
                    onClick={() => setColor(c)}
                    style={{
                      width: 20,
                      height: 20,
                      borderRadius: "50%",
                      border: color === c ? "2px solid var(--text-primary)" : "2px solid transparent",
                      background:
                        c === "blue"
                          ? "#4c8bf5"
                          : c === "green"
                            ? "#34c77b"
                            : c === "amber"
                              ? "#e6a23c"
                              : c === "purple"
                                ? "#a78bfa"
                                : c === "cyan"
                                  ? "#38bdf8"
                                  : "#ef5f5f",
                      cursor: "pointer",
                    }}
                  />
                ))}
              </div>
            </div>
            <div className="field full">
              <label>启动命令</label>
              <input
                className="mono"
                value={startupCommand}
                onChange={(e) => setStartupCommand(e.target.value)}
              />
            </div>
          </div>
        </div>
        <div className="modal-footer">
          <button className="btn" onClick={onClose}>
            取消
          </button>
          <button
            className="btn btn-primary"
            disabled={!hostname.trim() || saving}
            onClick={() => void handleSubmit()}
          >
            {saving ? "保存中" : "保存"}
          </button>
        </div>
      </div>
    </div>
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
    <div className="modal-backdrop" onClick={onCancel}>
      <div className="modal-card" data-testid="host-key-modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
            {isMismatch ? (
              <ShieldAlert size={16} style={{ color: "var(--red)" }} />
            ) : (
              <ShieldCheck size={16} style={{ color: "var(--amber)" }} />
            )}
            {isMismatch ? "主机密钥不匹配" : "确认主机指纹"}
          </span>
          <button className="btn btn-ghost btn-icon btn-sm" onClick={onCancel}>
            <X size={15} />
          </button>
        </div>
        <div className="modal-body">
          {isMismatch ? (
            <>
              <div className="danger-banner">远端指纹与本地记录不一致，已阻止连接</div>
              <div className="mono" style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                {error.host}:{error.port} · {error.key_type}
              </div>
              <div className="field">
                <label>本地指纹</label>
                <div className="fingerprint-box mono">{error.expected_fingerprint}</div>
              </div>
              <div className="field">
                <label>远端指纹</label>
                <div className="fingerprint-box mono">{error.actual_fingerprint}</div>
              </div>
            </>
          ) : (
            <>
              <div className="mono" style={{ fontSize: 13, color: "var(--text-secondary)" }}>
                {error.host}:{error.port} · {error.key_type}
              </div>
              <div className="field">
                <label>SHA-256</label>
                <div className="fingerprint-box mono">{error.fingerprint}</div>
              </div>
            </>
          )}
        </div>
        <div className="modal-footer">
          <button className="btn" onClick={onCancel}>
            {isMismatch ? "关闭" : "取消"}
          </button>
          {!isMismatch && (
            <>
              <button className="btn" onClick={onAcceptOnce}>
                仅本次
              </button>
              <button className="btn btn-primary" onClick={onTrustAndSave}>
                信任并连接
              </button>
            </>
          )}
        </div>
      </div>
    </div>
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
    <div className="modal-backdrop" onClick={onCancel}>
      <div className="modal-card" data-testid="auth-prompt-modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
            <KeyRound size={15} style={{ color: "var(--accent)" }} />
            {targetLabel}
          </span>
          <button className="btn btn-ghost btn-icon btn-sm" onClick={onCancel}>
            <X size={15} />
          </button>
        </div>
        <div className="modal-body">
          <div className="field">
            <label>密码</label>
            <input
              autoFocus
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") onSubmit(password, passphrase, saveKeychain);
              }}
            />
          </div>
          <div className="field">
            <label>私钥口令</label>
            <input
              type="password"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") onSubmit(password, passphrase, saveKeychain);
              }}
            />
          </div>
          {canSaveKeychain && (
            <div className="switch-row">
              <span>保存到钥匙串</span>
              <button
                type="button"
                className={`toggle${saveKeychain ? " on" : ""}`}
                onClick={() => setSaveKeychain((v) => !v)}
              />
            </div>
          )}
        </div>
        <div className="modal-footer">
          <button className="btn" onClick={onCancel}>
            取消
          </button>
          <button
            className="btn btn-primary"
            disabled={!password && !passphrase}
            onClick={() => onSubmit(password, passphrase, saveKeychain)}
          >
            连接
          </button>
        </div>
      </div>
    </div>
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
    <div className="modal-backdrop" onClick={onClose}>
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
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" data-testid="settings-modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <span>偏好设置</span>
          <button className="btn btn-ghost btn-icon btn-sm" onClick={onClose}>
            <X size={15} />
          </button>
        </div>
        <div className="modal-body">
          <div className="form-grid">
            <div className="field">
              <label>外观</label>
              <select
                value={draft.theme}
                onChange={(e) => {
                  const theme = e.target.value;
                  const terminal_theme =
                    theme === "light" && draft.terminal_theme === "graphite"
                      ? "porcelain"
                      : theme === "dark" && draft.terminal_theme === "porcelain"
                        ? "graphite"
                        : draft.terminal_theme;
                  apply({ theme, terminal_theme });
                }}
              >
                <option value="dark">深色</option>
                <option value="light">浅色</option>
              </select>
            </div>
            <div className="field">
              <label>终端配色</label>
              <select
                value={draft.terminal_theme}
                onChange={(e) => apply({ terminal_theme: e.target.value })}
              >
                <option value="graphite">Graphite</option>
                <option value="porcelain">Porcelain</option>
                <option value="tokyo-night">Tokyo Night</option>
                <option value="nord">Nord</option>
              </select>
            </div>
            <div className="field">
              <label>字号</label>
              <input
                type="number"
                min={10}
                max={22}
                className="mono"
                value={draft.terminal_font_size}
                onChange={(e) =>
                  apply({
                    terminal_font_size: Math.max(10, Math.min(22, Number(e.target.value) || 13)),
                  })
                }
              />
            </div>
            <div className="field">
              <label>光标</label>
              <select
                value={draft.cursor_style}
                onChange={(e) => apply({ cursor_style: e.target.value })}
              >
                <option value="bar">竖线</option>
                <option value="block">方块</option>
                <option value="underline">下划线</option>
              </select>
            </div>
            <div className="field full">
              <label>字体</label>
              <input
                className="mono"
                value={draft.terminal_font_family}
                onChange={(e) => apply({ terminal_font_family: e.target.value })}
              />
            </div>
          </div>

          <div className="switch-row">
            <span>严格校验主机指纹</span>
            <button
              type="button"
              className={`toggle${draft.strict_host_key ? " on" : ""}`}
              onClick={() => apply({ strict_host_key: !draft.strict_host_key })}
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
              <span className={`badge ${sshAgentAvailable ? "green" : ""}`}>
                SSH Agent · {sshAgentAvailable ? "已连接" : "未运行"}
              </span>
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
                <span className="badge mono">{k.key_type}</span>
              </div>
            ))}
          </div>
        </div>
        <div className="modal-footer">
          <button className="btn btn-primary" onClick={onClose}>
            完成
          </button>
        </div>
      </div>
    </div>
  );
}
