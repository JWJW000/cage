import {
  Download,
  KeyRound,
  Lock,
  Minus,
  Plus,
  RefreshCw,
  SlidersHorizontal,
  Trash2,
  Upload,
} from "lucide-react";
import {
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  deleteManagedSshKey,
  importSshKeyContent,
  importSshKeyFile,
  isTauriRuntime,
  listMonoFonts,
  pickPrivateKeyFile,
} from "../../api";
import {
  parseIpcError,
  type BastionSettings,
  type LocalSshKeyInfo,
  type MonoFontOption,
  type UpdateCheckResult,
  type UpdateProgressEvent,
} from "../../types";
import {
  Badge,
  Button,
  Dialog,
  Field,
  SegmentedControl,
  Switch,
  TextInput,
} from "../ui";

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
