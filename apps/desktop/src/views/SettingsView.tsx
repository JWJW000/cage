import { Suspense, lazy, useEffect, useState } from "react";
import {
  ArrowUpCircle,
  Bell,
  ChevronRight,
  Download,
  ExternalLink,
  Plus,
  RefreshCw,
  Sparkles,
  Terminal,
  Trash2,
} from "lucide-react";
import { MacPopUpButton } from "../components/ui/MacPopUpButton";
import { MacToggle } from "../components/ui/MacToggle";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import type {
  AppUpdateInfo,
  CageConfig,
  InstalledApp,
  LicenseState,
  LlmFetchModelsResult,
  LlmPresetDef,
  LlmProviderConfig,
  LlmTestResult,
  LocalImportPick,
  LocalImportResult,
  LocalImportSource,
  ModelPricingOverrideInput,
} from "../types";
import { fmtBytes, terminalDisplayLabel } from "../utils";

const LlmHubPanel = lazy(() =>
  import("../components/LlmHubPanel").then((m) => ({ default: m.LlmHubPanel }))
);

export type ThemeMode = "system" | "dark" | "light";
export type SettingsTab = "general" | "billing" | "llm";

interface Props {
  activeTab: SettingsTab;
  onTabChange: (t: SettingsTab) => void;
  theme: ThemeMode;
  onThemeChange: (t: ThemeMode) => void;
  config: CageConfig;
  llmPresets: LlmPresetDef[];
  onSaveConfig: (next: CageConfig) => void;
  onUpsertModelPricing: (entry: ModelPricingOverrideInput) => Promise<boolean | void>;
  onDeleteModelPricing: (modelPattern: string) => Promise<void>;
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
  onActivateLicense: (key: string) => Promise<boolean | void> | void;
  onDeactivateLicense: () => void;
  cageCliPath: string | null;
  installingCli: boolean;
  onInstallCli: () => void;
  availableTerminals?: InstalledApp[];
}

function NumericDraftInput({
  value,
  min = 0,
  allowZero = false,
  step = "0.1",
  width = 84,
  onCommit,
}: {
  value: number;
  min?: number;
  allowZero?: boolean;
  step?: string;
  width?: number;
  onCommit: (next: number) => void;
}) {
  const [draft, setDraft] = useState(String(value));
  const [focused, setFocused] = useState(false);

  useEffect(() => {
    if (!focused) {
      setDraft(String(value));
    }
  }, [value, focused]);

  const commit = (raw: string) => {
    const v = parseFloat(raw);
    const valid = !Number.isNaN(v) && Number.isFinite(v) && (allowZero ? v >= min : v > min);
    if (valid) {
      if (v !== value) {
        onCommit(v);
      }
      setDraft(String(v));
    } else {
      setDraft(String(value));
    }
  };

  return (
    <input
      type="number"
      step={step}
      className="mac-input mono"
      style={{ width, textAlign: "right" }}
      value={draft}
      onFocus={() => setFocused(true)}
      onChange={(e) => {
        const raw = e.target.value;
        setDraft(raw);
        const v = parseFloat(raw);
        if (
          !Number.isNaN(v) &&
          Number.isFinite(v) &&
          (allowZero ? v >= min : v > min) &&
          v !== value
        ) {
          onCommit(v);
        }
      }}
      onBlur={() => {
        setFocused(false);
        commit(draft);
      }}
      onKeyDown={(e) => {
        if (e.nativeEvent.isComposing || e.keyCode === 229) return;
        if (e.key === "Enter") {
          (e.currentTarget as HTMLInputElement).blur();
        }
      }}
    />
  );
}

export function SettingsView({
  activeTab,
  onTabChange,
  theme,
  onThemeChange,
  config,
  llmPresets,
  onSaveConfig,
  onUpsertModelPricing,
  onDeleteModelPricing,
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
  cageCliPath,
  installingCli,
  onInstallCli,
  availableTerminals = [],
}: Props) {
  const [keyInput, setKeyInput] = useState("");
  const [confirmDeactivate, setConfirmDeactivate] = useState(false);
  const [rootsDraft, setRootsDraft] = useState(config.memory_watch_roots.join(", "));
  const [showPricingForm, setShowPricingForm] = useState(false);
  const [pricingPattern, setPricingPattern] = useState("");
  const [pricingInput, setPricingInput] = useState("");
  const [pricingOutput, setPricingOutput] = useState("");
  const [pricingCacheRead, setPricingCacheRead] = useState("");
  const [pricingCacheWrite, setPricingCacheWrite] = useState("");
  const [confirmDeletePricing, setConfirmDeletePricing] = useState<string | null>(null);
  const [savingPricing, setSavingPricing] = useState(false);
  const [activatingLicense, setActivatingLicense] = useState(false);
  const pricingOverrides = config.custom_model_pricing ?? [];
  const effFx = config.fx_rate * config.group_multiplier;
  const isCny = config.currency !== "USD";
  const hub = config.llm_hub;
  const enabledProviderCount = hub?.providers.filter((p) => p.enabled).length ?? 0;
  const activeDef = hub?.default_model;
  const activeDefProvider = activeDef
    ? hub?.providers.find((p) => p.id === activeDef.provider_id)
    : null;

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
    <div className="settings-shell">
      <div className="settings-tabs-bar">
        <SegmentedControl<SettingsTab>
          value={activeTab}
          onChange={onTabChange}
          options={[
            { value: "general", label: "通用与通知" },
            {
              value: "billing",
              label: pricingOverrides.length ? `预算与定价 · ${pricingOverrides.length}` : "预算与定价",
            },
            {
              value: "llm",
              label: hub?.providers.length ? `模型服务 · ${hub.providers.length}` : "模型服务",
            },
          ]}
        />
        {activeTab !== "llm" && activeDef && activeDefProvider && (
          <button className="btn ghost sm" onClick={() => onTabChange("llm")}>
            <Sparkles size={12} style={{ color: "var(--accent)" }} />
            <span className="mono" style={{ fontSize: 11.5 }}>
              {activeDefProvider.name} / {activeDef.model_id}
            </span>
          </button>
        )}
      </div>

      {activeTab === "llm" ? (
        <Suspense fallback={<div className="skeleton" style={{ height: 320 }} />}>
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
        </Suspense>
      ) : activeTab === "billing" ? (
        <div className="settings-stack">
          {/* Billing & Budget */}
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
                  <NumericDraftInput
                    step="0.05"
                    width={72}
                    value={config.fx_rate}
                    onCommit={(v) => onSaveConfig({ ...config, fx_rate: v })}
                  />
                </div>
              </div>

              <div className="list-row">
                <div style={{ fontWeight: 500 }}>分组倍率</div>
                <NumericDraftInput
                  step="0.1"
                  width={84}
                  value={config.group_multiplier}
                  onCommit={(v) => onSaveConfig({ ...config, group_multiplier: v })}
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
                <div>
                  <div style={{ fontWeight: 500 }}>每月预算</div>
                  {isCny && (
                    <div className="muted mono" style={{ fontSize: 11.5 }}>
                      ≈ ¥{(config.monthly_budget_usd * effFx).toFixed(0)}
                    </div>
                  )}
                </div>
                <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <span className="muted mono">$</span>
                  <NumericDraftInput
                    step="1"
                    width={84}
                    value={config.monthly_budget_usd}
                    onCommit={(v) => onSaveConfig({ ...config, monthly_budget_usd: v })}
                  />
                </div>
              </div>

              <div className="list-row">
                <div>
                  <div style={{ fontWeight: 500 }}>5 小时窗口上限</div>
                  {isCny && (
                    <div className="muted mono" style={{ fontSize: 11.5 }}>
                      ≈ ¥{(config.block_limit_usd * effFx).toFixed(0)}
                    </div>
                  )}
                </div>
                <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <span className="muted mono">$</span>
                  <NumericDraftInput
                    step="1"
                    width={84}
                    value={config.block_limit_usd}
                    onCommit={(v) => onSaveConfig({ ...config, block_limit_usd: v })}
                  />
                </div>
              </div>

              <div className="list-row">
                <div style={{ fontWeight: 500 }}>预算超限熔断</div>
                <SegmentedControl
                  value={config.budget_guard_mode ?? "off"}
                  onChange={(mode) => onSaveConfig({ ...config, budget_guard_mode: mode })}
                  options={[
                    { value: "off", label: "关闭" },
                    { value: "warn", label: "软提醒" },
                    { value: "block", label: "阻断" },
                  ]}
                />
              </div>

              <div className="list-row">
                <div>
                  <div style={{ fontWeight: 500 }}>单会话提醒阈值</div>
                  {isCny && (
                    <div className="muted mono" style={{ fontSize: 11.5 }}>
                      ≈ ¥{((config.session_cost_warn_usd ?? 5) * effFx).toFixed(1)}
                    </div>
                  )}
                </div>
                <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <span className="muted mono">$</span>
                  <NumericDraftInput
                    step="0.5"
                    width={84}
                    min={0}
                    allowZero
                    value={config.session_cost_warn_usd ?? 5}
                    onCommit={(v) => onSaveConfig({ ...config, session_cost_warn_usd: v })}
                  />
                </div>
              </div>
            </div>
          </div>

          {/* Custom Model Pricing Overrides */}
          <div>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 6 }}>
              <span className="group-caption" style={{ paddingBottom: 0 }}>
                自定义模型定价 · {pricingOverrides.length}
              </span>
              <button
                className="btn sm"
                onClick={() => {
                  setPricingPattern("");
                  setPricingInput("");
                  setPricingOutput("");
                  setPricingCacheRead("");
                  setPricingCacheWrite("");
                  setShowPricingForm((v) => !v);
                }}
              >
                <Plus size={12} /> 新增定价规则
              </button>
            </div>
            <div className="inset-group">
              {showPricingForm && (
                <div
                  className="list-row"
                  style={{ flexDirection: "column", alignItems: "stretch", gap: 8, padding: "12px 14px" }}
                >
                  <input
                    className="mac-input mono"
                    placeholder="模型匹配前缀，例如 claude-sonnet-4-5"
                    value={pricingPattern}
                    onChange={(e) => setPricingPattern(e.target.value)}
                  />
                  <div style={{ display: "grid", gridTemplateColumns: "repeat(4, minmax(0, 1fr))", gap: 6 }}>
                    <input
                      type="number"
                      step="0.01"
                      className="mac-input mono"
                      placeholder="输入 $/1M"
                      value={pricingInput}
                      onChange={(e) => setPricingInput(e.target.value)}
                    />
                    <input
                      type="number"
                      step="0.01"
                      className="mac-input mono"
                      placeholder="输出 $/1M"
                      value={pricingOutput}
                      onChange={(e) => setPricingOutput(e.target.value)}
                    />
                    <input
                      type="number"
                      step="0.01"
                      className="mac-input mono"
                      placeholder="缓存读 $/1M"
                      value={pricingCacheRead}
                      onChange={(e) => setPricingCacheRead(e.target.value)}
                    />
                    <input
                      type="number"
                      step="0.01"
                      className="mac-input mono"
                      placeholder="缓存写 $/1M"
                      value={pricingCacheWrite}
                      onChange={(e) => setPricingCacheWrite(e.target.value)}
                    />
                  </div>
                  <div style={{ display: "flex", justifyContent: "flex-end", gap: 6 }}>
                    <button className="btn ghost sm" onClick={() => setShowPricingForm(false)}>
                      取消
                    </button>
                    <button
                      className="btn primary sm"
                      disabled={savingPricing || !pricingPattern.trim()}
                      onClick={async () => {
                        if (savingPricing) return;
                        const parseOptionalRate = (raw: string): number | null => {
                          const trimmed = raw.trim();
                          if (!trimmed) return null;
                          const n = Number(trimmed);
                          return Number.isFinite(n) && n >= 0 ? n : null;
                        };
                        const inRate = Math.max(0, parseFloat(pricingInput) || 0);
                        const outRate = Math.max(0, parseFloat(pricingOutput) || 0);
                        setSavingPricing(true);
                        try {
                          const ok = await onUpsertModelPricing({
                            model_pattern: pricingPattern.trim(),
                            input_per_m: inRate,
                            output_per_m: outRate,
                            cache_read_per_m: parseOptionalRate(pricingCacheRead),
                            cache_write_per_m: parseOptionalRate(pricingCacheWrite),
                          });
                          if (ok !== false) {
                            setShowPricingForm(false);
                          }
                        } finally {
                          setSavingPricing(false);
                        }
                      }}
                    >
                      {savingPricing ? "保存中..." : "保存定价"}
                    </button>
                  </div>
                </div>
              )}
              {pricingOverrides.length === 0 && !showPricingForm ? (
                <div className="list-row muted" style={{ justifyContent: "center", padding: 16 }}>
                  暂无自定义模型定价规则
                </div>
              ) : (
                pricingOverrides.map((ov) => (
                  <div className="list-row" key={ov.model_pattern}>
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div className="mono truncate" style={{ fontWeight: 600 }}>
                        {ov.model_pattern}
                      </div>
                      <div className="muted mono" style={{ fontSize: 11.5, marginTop: 2 }}>
                        输入 ${ov.input_per_m} · 输出 ${ov.output_per_m} · 缓存读 ${ov.cache_read_per_m} · 缓存写 ${ov.cache_write_per_m}
                      </div>
                    </div>
                    <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                      <button
                        className="btn ghost sm"
                        onClick={() => {
                          setPricingPattern(ov.model_pattern);
                          setPricingInput(String(ov.input_per_m));
                          setPricingOutput(String(ov.output_per_m));
                          setPricingCacheRead(String(ov.cache_read_per_m));
                          setPricingCacheWrite(String(ov.cache_write_per_m));
                          setShowPricingForm(true);
                        }}
                      >
                        编辑
                      </button>
                      {confirmDeletePricing === ov.model_pattern ? (
                        <>
                          <button
                            type="button"
                            className="btn danger sm"
                            onClick={() => {
                              onDeleteModelPricing(ov.model_pattern);
                              setConfirmDeletePricing(null);
                            }}
                          >
                            确认删除
                          </button>
                          <button
                            type="button"
                            className="btn ghost sm"
                            onClick={() => setConfirmDeletePricing(null)}
                          >
                            取消
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          className="icon-btn"
                          style={{ color: "var(--coral)" }}
                          title={`删除 ${ov.model_pattern}`}
                          onClick={() => setConfirmDeletePricing(ov.model_pattern)}
                        >
                          <Trash2 size={12} />
                        </button>
                      )}
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      ) : (
        <div className="settings-stack">
          {/* Group 1: Appearance & Startup */}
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

          {/* Group 2: Models & Watch Roots */}
          <div>
            <div className="group-caption">模型与扫描目录</div>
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
                      commitWatchRoots();
                      (e.target as HTMLInputElement).blur();
                    }
                  }}
                />
              </div>
            </div>
          </div>

          {/* Group 3: Notifications & CLI */}
          <div>
            <div className="group-caption">通知与命令行</div>
            <div className="inset-group">
              <div className="list-row">
                <div style={{ fontWeight: 500 }}>默认终端</div>
                <MacPopUpButton
                  value={config.preferred_terminal ?? "auto"}
                  options={[
                    { value: "auto", label: "自动检测" },
                    ...availableTerminals.map((t) => ({
                      value: t.id,
                      label: terminalDisplayLabel(t),
                    })),
                  ]}
                  onChange={(v) => onSaveConfig({ ...config, preferred_terminal: v })}
                />
              </div>
              <div className="list-row">
                <div style={{ fontWeight: 500 }}>桌面端实时审批</div>
                <MacToggle
                  checked={config.interactive_approval ?? true}
                  onChange={(v) => onSaveConfig({ ...config, interactive_approval: v })}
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
                />
              </div>
              <div className="list-row">
                <div style={{ fontWeight: 500 }}>高危命令拦截通知</div>
                <MacToggle
                  checked={config.notify_on_guard_block}
                  onChange={(v) => onSaveConfig({ ...config, notify_on_guard_block: v })}
                />
              </div>
              <div className="list-row">
                <div style={{ fontWeight: 500 }}>预算超限预警通知</div>
                <MacToggle
                  checked={config.notify_on_budget_alert}
                  onChange={(v) => onSaveConfig({ ...config, notify_on_budget_alert: v })}
                />
              </div>
              <div className="list-row">
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div style={{ fontWeight: 500 }}>命令行工具</div>
                  <div className="muted mono truncate" style={{ fontSize: 11.5, marginTop: 2 }}>
                    {cageCliPath ?? "未检测到 cage"}
                  </div>
                </div>
                <button
                  className="btn sm"
                  disabled={installingCli}
                  onClick={onInstallCli}
                >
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

          {/* Group 4: Software Update */}
          <div>
            <div className="group-caption">软件更新</div>
            <div className="inset-group">
              <div className="list-row">
                <div>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <span style={{ fontWeight: 500 }}>当前版本</span>
                    <span className="mono" style={{ fontWeight: 600 }}>
                      v{updateInfo?.current_version ?? "0.7.0"}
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

          {/* Group 5: License */}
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
                    {license.activated_at
                      ? `已激活 · ${license.activated_at.slice(0, 10)}`
                      : "永久授权已激活"}
                  </div>
                  {confirmDeactivate ? (
                    <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                      <button
                        type="button"
                        className="btn ghost sm"
                        onClick={() => setConfirmDeactivate(false)}
                      >
                        取消
                      </button>
                      <button
                        type="button"
                        className="btn danger sm"
                        onClick={() => {
                          setConfirmDeactivate(false);
                          onDeactivateLicense();
                        }}
                      >
                        确认取消授权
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
      )}
    </div>
  );
}
