import { useEffect, useState } from "react";
import {
  ArrowUpCircle,
  Bell,
  ChevronRight,
  Download,
  ExternalLink,
  RefreshCw,
  Sparkles,
  Terminal,
} from "lucide-react";
import { MacPopUpButton } from "../../components/ui/MacPopUpButton";
import { MacToggle } from "../../components/ui/MacToggle";
import { SegmentedControl } from "../../components/ui/SegmentedControl";
import { clickableRowProps } from "../../lib/a11y";
import type {
  AppUpdateInfo,
  CageConfig,
  InstalledApp,
  LicenseState,
  LlmModelRef,
  LlmProviderConfig,
} from "../../types";
import { buildTerminalOptions, fmtBytes, fmtLocalTime } from "../../utils";
import type { SettingsTab, ThemeMode } from "../SettingsView";

interface Props {
  fallbackVersion: string;
  theme: ThemeMode;
  onThemeChange: (t: ThemeMode) => void;
  config: CageConfig;
  onSaveConfig: (next: CageConfig) => void;
  onTabChange: (t: SettingsTab) => void;
  enabledProviderCount: number;
  activeDef: LlmModelRef | null | undefined;
  activeDefProvider: LlmProviderConfig | null | undefined;
  autostart: boolean;
  onToggleAutostart: (next: boolean) => void;
  onTestNotify: () => void;
  updateInfo: AppUpdateInfo | null;
  checkingUpdate: boolean;
  installingUpdate: boolean;
  onCheckUpdate: () => void;
  onInstallUpdate: (dryRun: boolean) => void;
  onOpenExternalUrl: (url: string) => void;
  license: LicenseState | null;
  onActivateLicense: (key: string) => Promise<boolean | void> | void;
  onDeactivateLicense: () => Promise<void> | void;
  cageCliPath: string | null;
  installingCli: boolean;
  onInstallCli: () => void;
  availableTerminals: InstalledApp[];
}

export function SettingsGeneralTab({
  fallbackVersion,
  theme,
  onThemeChange,
  config,
  onSaveConfig,
  onTabChange,
  enabledProviderCount,
  activeDef,
  activeDefProvider,
  autostart,
  onToggleAutostart,
  onTestNotify,
  updateInfo,
  checkingUpdate,
  installingUpdate,
  onCheckUpdate,
  onInstallUpdate,
  onOpenExternalUrl,
  license,
  onActivateLicense,
  onDeactivateLicense,
  cageCliPath,
  installingCli,
  onInstallCli,
  availableTerminals,
}: Props) {
  const [keyInput, setKeyInput] = useState("");
  const [confirmDeactivate, setConfirmDeactivate] = useState(false);
  const [rootsDraft, setRootsDraft] = useState(config.memory_watch_roots.join(", "));
  const [activatingLicense, setActivatingLicense] = useState(false);
  const [deactivatingLicense, setDeactivatingLicense] = useState(false);

  const syncedRootsKey = config.memory_watch_roots.join(", ");
  useEffect(() => {
    setRootsDraft(syncedRootsKey);
  }, [syncedRootsKey]);

  const commitWatchRoots = () => {
    const nextRoots = rootsDraft
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (nextRoots.join(", ") !== syncedRootsKey) {
      onSaveConfig({ ...config, memory_watch_roots: nextRoots });
    }
  };

  return (
    <div className="settings-stack">
      <div>
        <div className="group-caption">外观与启动</div>
        <div className="inset-group">
          <div className="list-row">
            <div style={{ fontWeight: 500 }}>外观</div>
            <SegmentedControl<ThemeMode>
              value={theme}
              onChange={onThemeChange}
              options={[
                { value: "system", label: "跟随系统" },
                { value: "dark", label: "深色" },
                { value: "light", label: "浅色" },
              ]}
            />
          </div>

          <div className="list-row">
            <div style={{ fontWeight: 500 }}>开机自启</div>
            <MacToggle checked={autostart} onChange={onToggleAutostart} ariaLabel="开机自启" />
          </div>
        </div>
      </div>

      <div>
        <div className="group-caption">模型与扫描目录</div>
        <div className="inset-group">
          <div
            className="list-row clickable"
            onClick={() => onTabChange("llm")}
            {...clickableRowProps(() => onTabChange("llm"))}
          >
            <div>
              <div style={{ fontWeight: 500, display: "flex", alignItems: "center", gap: 7 }}>
                <Sparkles size={13} style={{ color: "var(--accent)" }} />
                <span>模型服务</span>
                {enabledProviderCount > 0 && (
                  <span className="tag emerald">{enabledProviderCount} 个已启用</span>
                )}
              </div>
              {activeDef && activeDefProvider && (
                <div className="muted mono" style={{ fontSize: 11.5, marginTop: 2 }}>
                  {activeDefProvider.name} / {activeDef.model_id}
                </div>
              )}
            </div>
            <ChevronRight size={14} className="muted" />
          </div>

          <div className="list-row" style={{ gap: 10 }}>
            <div style={{ fontWeight: 500 }}>额外扫描目录</div>
            <input
              className="mac-input mono"
              style={{ width: "min(280px, 100%)" }}
              placeholder="多个目录以逗号分隔，例如 ~/my-repos, ~/lab"
              title="失焦或按回车保存"
              value={rootsDraft}
              onChange={(e) => setRootsDraft(e.target.value)}
              onBlur={commitWatchRoots}
              onKeyDown={(e) => {
                if (e.nativeEvent.isComposing || e.keyCode === 229) return;
                if (e.key === "Enter") {
                  (e.currentTarget as HTMLInputElement).blur();
                }
              }}
            />
          </div>
        </div>
      </div>

      <div>
        <div className="group-caption">通知与命令行</div>
        <div className="inset-group">
          <div className="list-row">
            <div style={{ fontWeight: 500 }}>默认终端</div>
            <MacPopUpButton
              value={config.preferred_terminal ?? "auto"}
              options={buildTerminalOptions(availableTerminals)}
              onChange={(v) => onSaveConfig({ ...config, preferred_terminal: v })}
            />
          </div>
          <div className="list-row">
            <div style={{ fontWeight: 500 }}>桌面端实时审批</div>
            <MacToggle
              checked={config.interactive_approval ?? true}
              onChange={(v) => onSaveConfig({ ...config, interactive_approval: v })}
              ariaLabel="桌面端实时审批"
            />
          </div>
          <div className="list-row">
            <div style={{ fontWeight: 500 }}>通知过滤</div>
            <SegmentedControl
              value={config.notify_filter ?? "all"}
              onChange={(v) => onSaveConfig({ ...config, notify_filter: v })}
              options={[
                { value: "all", label: "全部" },
                { value: "approvals", label: "仅审批" },
                { value: "off", label: "静音" },
              ]}
            />
          </div>
          <div className="list-row">
            <div style={{ fontWeight: 500 }}>提示音</div>
            <MacToggle
              checked={config.notify_sound ?? true}
              onChange={(v) => onSaveConfig({ ...config, notify_sound: v })}
              ariaLabel="提示音"
            />
          </div>
          <div className="list-row">
            <div style={{ fontWeight: 500 }}>高危命令拦截通知</div>
            <MacToggle
              checked={config.notify_on_guard_block}
              onChange={(v) => onSaveConfig({ ...config, notify_on_guard_block: v })}
              ariaLabel="高危命令拦截通知"
            />
          </div>
          <div className="list-row">
            <div style={{ fontWeight: 500 }}>预算超限预警通知</div>
            <MacToggle
              checked={config.notify_on_budget_alert}
              onChange={(v) => onSaveConfig({ ...config, notify_on_budget_alert: v })}
              ariaLabel="预算超限预警通知"
            />
          </div>
          <div className="list-row">
            <div style={{ minWidth: 0, flex: 1 }}>
              <div style={{ fontWeight: 500 }}>命令行工具</div>
              <div className="muted mono truncate" style={{ fontSize: 11.5, marginTop: 2 }}>
                {cageCliPath ?? "未检测到 cage"}
              </div>
            </div>
            <button className="btn sm" disabled={installingCli} onClick={onInstallCli}>
              <Terminal size={12} />
              <span>{installingCli ? "安装中..." : cageCliPath ? "重新链接到 PATH" : "安装到 PATH"}</span>
            </button>
          </div>
          <div className="list-row">
            <div style={{ fontWeight: 500 }}>系统通知测试</div>
            <button className="btn sm" onClick={onTestNotify}>
              <Bell size={12} /> 发送测试
            </button>
          </div>
        </div>
      </div>

      <div>
        <div className="group-caption">软件更新</div>
        <div className="inset-group">
          <div className="list-row">
            <div>
              <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <span style={{ fontWeight: 500 }}>当前版本</span>
                <span className="mono" style={{ fontWeight: 600 }}>
                  v{updateInfo?.current_version ?? fallbackVersion}
                </span>
                {updateInfo &&
                  (updateInfo.has_update ? (
                    <span className="tag accent">
                      <ArrowUpCircle size={11} /> v{updateInfo.latest_version}
                    </span>
                  ) : (
                    <span className="tag emerald">已是最新</span>
                  ))}
              </div>
              {updateInfo && (
                <div className="muted" style={{ fontSize: 11.5, marginTop: 2 }}>
                  {updateInfo.has_update
                    ? `${updateInfo.release_name}${updateInfo.asset_size_bytes > 0 ? ` · ${fmtBytes(updateInfo.asset_size_bytes)}` : ""}`
                    : `上次检查 ${fmtLocalTime(updateInfo.checked_at).slice(0, 5)}`}
                </div>
              )}
            </div>
            <button
              className="btn sm"
              disabled={checkingUpdate || installingUpdate}
              onClick={onCheckUpdate}
            >
              <RefreshCw size={12} className={checkingUpdate ? "spin" : ""} />
              <span>{checkingUpdate ? "检查中..." : "检查更新"}</span>
            </button>
          </div>

          {updateInfo?.has_update && (
            <div
              className="list-row"
              style={{ flexDirection: "column", alignItems: "stretch", gap: 10, padding: "12px 14px" }}
            >
              {updateInfo.release_notes && (
                <div
                  className="kv-code"
                  style={{
                    fontFamily: "var(--font-sans)",
                    fontSize: 12,
                    lineHeight: 1.55,
                    maxHeight: 168,
                    overflowY: "auto",
                  }}
                >
                  {updateInfo.release_notes}
                </div>
              )}

              <div style={{ display: "flex", alignItems: "center", justifyContent: "flex-end", gap: 6, flexWrap: "wrap" }}>
                <button
                  className="btn ghost sm"
                  onClick={() => onOpenExternalUrl(updateInfo.html_url)}
                >
                  <ExternalLink size={12} /> 发布页
                </button>
                <button
                  className="btn sm"
                  disabled={installingUpdate}
                  onClick={() => onInstallUpdate(true)}
                >
                  预览
                </button>
                <button
                  className="btn primary sm"
                  disabled={installingUpdate}
                  onClick={() => onInstallUpdate(false)}
                >
                  <Download size={12} className={installingUpdate ? "spin" : ""} />
                  <span>
                    {installingUpdate
                      ? "更新中..."
                      : updateInfo.can_auto_replace
                      ? `更新至 v${updateInfo.latest_version}`
                      : `下载 v${updateInfo.latest_version}`}
                  </span>
                </button>
              </div>
            </div>
          )}
        </div>
      </div>

      <div>
        <div className="group-caption">授权</div>
        <div className="inset-group">
          <div className="list-row">
            <div>
              <div style={{ fontWeight: 500 }}>当前方案</div>
              {license?.active ? (
                <div className="muted mono" style={{ fontSize: 11.5, marginTop: 2 }}>
                  {license.masked_key} · {license.instance_id ?? "本机"}
                </div>
              ) : (
                (license?.masked_key || (license?.plan && license.plan !== "free" && license.message)) && (
                  <div className="muted" style={{ fontSize: 11.5, marginTop: 2 }}>
                    {[license?.masked_key, license?.message].filter(Boolean).join(" · ")}
                  </div>
                )
              )}
            </div>
            <span className={`tag ${license?.active ? "emerald" : "muted"}`}>
              {license?.active ? "专业版" : "基础版"}
            </span>
          </div>

          {license?.active ? (
            <div className="list-row">
              <div className="muted" style={{ fontSize: 12 }}>
                {license.activated_at
                  ? `已激活 · ${license.activated_at.slice(0, 10)}`
                  : "永久授权已激活"}
              </div>
              {confirmDeactivate ? (
                <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <button
                    type="button"
                    className="btn ghost sm"
                    disabled={deactivatingLicense}
                    onClick={() => setConfirmDeactivate(false)}
                  >
                    取消
                  </button>
                  <button
                    type="button"
                    className="btn danger sm"
                    disabled={deactivatingLicense}
                    onClick={async () => {
                      if (deactivatingLicense) return;
                      setDeactivatingLicense(true);
                      try {
                        await onDeactivateLicense();
                        setConfirmDeactivate(false);
                      } finally {
                        setDeactivatingLicense(false);
                      }
                    }}
                  >
                    {deactivatingLicense ? "处理中..." : "确认取消授权"}
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  className="btn ghost sm"
                  style={{ color: "var(--coral)" }}
                  onClick={() => setConfirmDeactivate(true)}
                >
                  取消授权
                </button>
              )}
            </div>
          ) : (
            <div className="list-row" style={{ gap: 10 }}>
              <input
                className="mac-input mono"
                style={{ flex: 1 }}
                value={keyInput}
                onChange={(e) => setKeyInput(e.target.value)}
                onKeyDown={async (e) => {
                  if (e.nativeEvent.isComposing || e.keyCode === 229) return;
                  if (e.key === "Enter" && keyInput.trim() && !activatingLicense) {
                    setActivatingLicense(true);
                    try {
                      const ok = await onActivateLicense(keyInput.trim());
                      if (ok !== false) setKeyInput("");
                    } finally {
                      setActivatingLicense(false);
                    }
                  }
                }}
                placeholder="CAGE-XXXX-..."
              />
              <button
                className="btn primary sm"
                disabled={activatingLicense || !keyInput.trim()}
                onClick={async () => {
                  if (activatingLicense || !keyInput.trim()) return;
                  setActivatingLicense(true);
                  try {
                    const ok = await onActivateLicense(keyInput.trim());
                    if (ok !== false) setKeyInput("");
                  } finally {
                    setActivatingLicense(false);
                  }
                }}
              >
                {activatingLicense ? "激活中..." : "激活"}
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
