import { useState } from "react";
import {
  ArrowUpCircle,
  Bell,
  ChevronRight,
  Download,
  ExternalLink,
  RefreshCw,
  Sparkles,
} from "lucide-react";
import { LlmHubPanel } from "../components/LlmHubPanel";
import { MacToggle } from "../components/ui/MacToggle";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import type {
  AppUpdateInfo,
  CageConfig,
  LicenseState,
  LlmFetchModelsResult,
  LlmPresetDef,
  LlmProviderConfig,
  LlmTestResult,
  LocalImportPick,
  LocalImportResult,
  LocalImportSource,
} from "../types";
import { fmtBytes } from "../utils";

export type ThemeMode = "system" | "dark" | "light";
export type SettingsTab = "general" | "llm";

interface Props {
  activeTab: SettingsTab;
  onTabChange: (t: SettingsTab) => void;
  theme: ThemeMode;
  onThemeChange: (t: ThemeMode) => void;
  config: CageConfig;
  llmPresets: LlmPresetDef[];
  onSaveConfig: (next: CageConfig) => void;
  onDiscoverLocalLlm: () => Promise<LocalImportSource[]>;
  onImportLocalLlm: (picks: LocalImportPick[]) => Promise<LocalImportResult | null>;
  onFetchLlmModels: (provider: LlmProviderConfig) => Promise<LlmFetchModelsResult | null>;
  onTestLlmProvider: (provider: LlmProviderConfig, modelId?: string) => Promise<LlmTestResult | null>;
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
  onActivateLicense: (key: string) => void;
  onDeactivateLicense: () => void;
}

export function SettingsView({
  activeTab,
  onTabChange,
  theme,
  onThemeChange,
  config,
  llmPresets,
  onSaveConfig,
  onDiscoverLocalLlm,
  onImportLocalLlm,
  onFetchLlmModels,
  onTestLlmProvider,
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
}: Props) {
  const [keyInput, setKeyInput] = useState("");
  const effFx = config.fx_rate * config.group_multiplier;
  const hub = config.llm_hub;
  const enabledProviderCount = hub?.providers.filter((p) => p.enabled).length ?? 0;
  const activeDef = hub?.default_model;
  const activeDefProvider = activeDef
    ? hub?.providers.find((p) => p.id === activeDef.provider_id)
    : null;

  return (
    <div className="settings-shell">
      <div className="settings-tabs-bar">
        <SegmentedControl<SettingsTab>
          value={activeTab}
          onChange={onTabChange}
          options={[
            { value: "general", label: "通用" },
            {
              value: "llm",
              label: hub?.providers.length ? `模型服务 · ${hub.providers.length}` : "模型服务",
            },
          ]}
        />
        {activeTab === "general" && activeDef && activeDefProvider && (
          <button className="btn ghost sm" onClick={() => onTabChange("llm")}>
            <Sparkles size={12} style={{ color: "var(--accent)" }} />
            <span className="mono" style={{ fontSize: 11.5 }}>
              {activeDefProvider.name} / {activeDef.model_id}
            </span>
          </button>
        )}
      </div>

      {activeTab === "llm" ? (
        <LlmHubPanel
          config={config}
          presets={llmPresets}
          onSaveConfig={onSaveConfig}
          onDiscoverLocal={onDiscoverLocalLlm}
          onImportLocal={onImportLocalLlm}
          onFetchModels={onFetchLlmModels}
          onTestProvider={onTestLlmProvider}
          onOpenExternalUrl={onOpenExternalUrl}
        />
      ) : (
        <div className="settings-stack">
          {/* Group 1: General */}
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
                <MacToggle checked={autostart} onChange={onToggleAutostart} />
              </div>
            </div>
          </div>

          {/* Group 2: Billing & Budget */}
          <div>
            <div className="group-caption">账单与预算</div>
            <div className="inset-group">
              <div className="list-row">
                <div style={{ fontWeight: 500 }}>显示货币</div>
                <SegmentedControl
                  value={config.currency === "USD" ? "USD" : "CNY"}
                  onChange={(cur) => onSaveConfig({ ...config, currency: cur })}
                  options={[
                    { value: "CNY", label: "¥ 人民币" },
                    { value: "USD", label: "$ 美元" },
                  ]}
                />
              </div>

              <div className="list-row" style={{ flexWrap: "wrap" }}>
                <div>
                  <div style={{ fontWeight: 500 }}>充值汇率</div>
                  <div className="muted mono" style={{ fontSize: 11.5 }}>
                    ¥{effFx.toFixed(2)} / $1 · {((effFx / 7.25) * 10).toFixed(1)} 折
                  </div>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                  {[7.25, 2.0, 1.0, 0.5].map((preset) => (
                    <button
                      key={preset}
                      className={`btn sm ${Math.abs(config.fx_rate - preset) < 0.01 ? "primary" : "ghost"}`}
                      onClick={() => onSaveConfig({ ...config, fx_rate: preset })}
                    >
                      {preset}
                    </button>
                  ))}
                  <input
                    type="number"
                    step="0.05"
                    className="mac-input mono"
                    style={{ width: 72, textAlign: "right" }}
                    value={config.fx_rate}
                    onChange={(e) => {
                      const v = parseFloat(e.target.value);
                      if (!Number.isNaN(v) && v > 0) onSaveConfig({ ...config, fx_rate: v });
                    }}
                  />
                </div>
              </div>

              <div className="list-row">
                <div style={{ fontWeight: 500 }}>分组倍率</div>
                <input
                  type="number"
                  step="0.1"
                  className="mac-input mono"
                  style={{ width: 84, textAlign: "right" }}
                  value={config.group_multiplier}
                  onChange={(e) => {
                    const v = parseFloat(e.target.value);
                    if (!Number.isNaN(v) && v > 0) onSaveConfig({ ...config, group_multiplier: v });
                  }}
                />
              </div>

              <div className="list-row" title="开启后将 Prompt Cache 读取按全价输入计费">
                <div style={{ fontWeight: 500 }}>忽略缓存折扣</div>
                <MacToggle
                  checked={config.disable_cache_discount}
                  onChange={(v) => onSaveConfig({ ...config, disable_cache_discount: v })}
                />
              </div>

              <div className="list-row">
                <div style={{ fontWeight: 500 }}>每月预算</div>
                <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <span className="muted mono">$</span>
                  <input
                    type="number"
                    className="mac-input mono"
                    style={{ width: 84, textAlign: "right" }}
                    value={config.monthly_budget_usd}
                    onChange={(e) => {
                      const v = parseFloat(e.target.value);
                      if (!Number.isNaN(v) && v > 0) {
                        onSaveConfig({ ...config, monthly_budget_usd: v });
                      }
                    }}
                  />
                </div>
              </div>
            </div>
          </div>

          {/* Group 3: Models & Memory */}
          <div>
            <div className="group-caption">模型与记忆</div>
            <div className="inset-group">
              <div className="list-row clickable" onClick={() => onTabChange("llm")}>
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

              <div className="list-row">
                <div style={{ fontWeight: 500 }}>额外扫描目录</div>
                <input
                  className="mac-input mono"
                  style={{ width: "min(240px, 100%)" }}
                  placeholder="~/my-repos, ~/lab"
                  value={config.memory_watch_roots.join(", ")}
                  onChange={(e) =>
                    onSaveConfig({
                      ...config,
                      memory_watch_roots: e.target.value
                        .split(",")
                        .map((s) => s.trim())
                        .filter(Boolean),
                    })
                  }
                />
              </div>
            </div>
          </div>

          {/* Group 4: Notifications */}
          <div>
            <div className="group-caption">通知</div>
            <div className="inset-group">
              <div className="list-row">
                <div style={{ fontWeight: 500 }}>高危命令拦截通知</div>
                <MacToggle
                  checked={config.notify_on_guard_block}
                  onChange={(v) => onSaveConfig({ ...config, notify_on_guard_block: v })}
                />
              </div>
              <div className="list-row">
                <div style={{ fontWeight: 500 }}>系统通知测试</div>
                <button className="btn sm" onClick={onTestNotify}>
                  <Bell size={12} /> 发送测试
                </button>
              </div>
            </div>
          </div>

          {/* Group 5: Software Update */}
          <div>
            <div className="group-caption">软件更新</div>
            <div className="inset-group">
              <div className="list-row">
                <div>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <span style={{ fontWeight: 500 }}>当前版本</span>
                    <span className="mono" style={{ fontWeight: 600 }}>
                      v{updateInfo?.current_version ?? "0.4.0"}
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
                        : `上次检查 ${new Date(updateInfo.checked_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`}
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

          {/* Group 6: License */}
          <div>
            <div className="group-caption">授权</div>
            <div className="inset-group">
              <div className="list-row">
                <div>
                  <div style={{ fontWeight: 500 }}>当前方案</div>
                  {license?.active && (
                    <div className="muted mono" style={{ fontSize: 11.5, marginTop: 2 }}>
                      {license.masked_key} · {license.instance_id ?? "本机"}
                    </div>
                  )}
                </div>
                <span className={`tag ${license?.active ? "emerald" : "muted"}`}>
                  {license?.active ? "专业版" : "基础版"}
                </span>
              </div>

              {license?.active ? (
                <div className="list-row">
                  <div className="muted" style={{ fontSize: 12 }}>
                    有效期至 {license.offline_grace_until?.slice(0, 10) ?? "-"}
                  </div>
                  <button className="btn ghost sm" style={{ color: "var(--coral)" }} onClick={onDeactivateLicense}>
                    取消授权
                  </button>
                </div>
              ) : (
                <div className="list-row" style={{ gap: 10 }}>
                  <input
                    className="mac-input mono"
                    style={{ flex: 1 }}
                    value={keyInput}
                    onChange={(e) => setKeyInput(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && keyInput.trim()) {
                        onActivateLicense(keyInput.trim());
                        setKeyInput("");
                      }
                    }}
                    placeholder="CAGE-XXXX-..."
                  />
                  <button
                    className="btn primary sm"
                    disabled={!keyInput.trim()}
                    onClick={() => {
                      onActivateLicense(keyInput.trim());
                      setKeyInput("");
                    }}
                  >
                    激活
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
