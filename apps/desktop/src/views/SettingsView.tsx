import { Suspense, lazy } from "react";
import { Sparkles } from "lucide-react";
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
import { SettingsBillingTab } from "./settings/SettingsBillingTab";
import { SettingsGeneralTab } from "./settings/SettingsGeneralTab";

const LlmHubPanel = lazy(() =>
  import("../components/LlmHubPanel").then((m) => ({ default: m.LlmHubPanel }))
);

const DEFAULT_FALLBACK_VERSION = "0.8.0";

export type ThemeMode = "system" | "dark" | "light";
export type SettingsTab = "general" | "billing" | "llm";

interface Props {
  activeTab: SettingsTab;
  onTabChange: (t: SettingsTab) => void;
  theme: ThemeMode;
  onThemeChange: (t: ThemeMode) => void;
  config: CageConfig;
  llmPresets: LlmPresetDef[];
  onSaveConfig: (next: CageConfig, options?: { immediate?: boolean }) => Promise<boolean> | void;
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
  const pricingOverrides = config.custom_model_pricing ?? [];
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
        <SettingsBillingTab
          config={config}
          onSaveConfig={onSaveConfig}
          onUpsertModelPricing={onUpsertModelPricing}
          onDeleteModelPricing={onDeleteModelPricing}
        />
      ) : (
        <SettingsGeneralTab
          fallbackVersion={DEFAULT_FALLBACK_VERSION}
          theme={theme}
          onThemeChange={onThemeChange}
          config={config}
          onSaveConfig={onSaveConfig}
          onTabChange={onTabChange}
          enabledProviderCount={enabledProviderCount}
          activeDef={activeDef}
          activeDefProvider={activeDefProvider}
          autostart={autostart}
          onToggleAutostart={onToggleAutostart}
          onTestNotify={onTestNotify}
          updateInfo={updateInfo}
          checkingUpdate={checkingUpdate}
          installingUpdate={installingUpdate}
          onCheckUpdate={onCheckUpdate}
          onInstallUpdate={onInstallUpdate}
          onOpenExternalUrl={onOpenExternalUrl}
          license={license}
          onActivateLicense={onActivateLicense}
          onDeactivateLicense={onDeactivateLicense}
          cageCliPath={cageCliPath}
          installingCli={installingCli}
          onInstallCli={onInstallCli}
          availableTerminals={availableTerminals}
        />
      )}
    </div>
  );
}
