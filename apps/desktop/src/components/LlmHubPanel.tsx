import { useEffect, useMemo, useRef, useState } from "react";
import { Download, Plus, Search, Sparkles } from "lucide-react";
import { MacPopUpButton } from "./ui/MacPopUpButton";
import { MacToggle } from "./ui/MacToggle";
import { ESCAPE_PRIORITY, useEscapeLayer } from "./ui/escapeStack";
import { LlmLocalImportModal, LlmPresetPickerModal } from "./llm/LlmModals";
import { LlmProviderDetailPane } from "./llm/LlmProviderDetailPane";
import { clickableRowProps } from "../lib/a11y";
import {
  PROTOCOL_SHORT,
  SOURCE_LABELS,
  decodeRef,
  encodeRef,
  inferModelItem,
} from "./llm/llmMeta";
import type {
  CageConfig,
  LlmFetchModelsResult,
  LlmHubConfig,
  LlmModelRef,
  LlmPresetDef,
  LlmProviderConfig,
  LlmTestResult,
  LocalImportPick,
  LocalImportResult,
  LocalImportSource,
} from "../types";

interface Props {
  config: CageConfig;
  presets: LlmPresetDef[];
  onSaveConfig: (next: CageConfig, options?: { immediate?: boolean }) => Promise<boolean> | void;
  onDiscoverLocal: () => Promise<LocalImportSource[]>;
  onImportLocal: (picks: LocalImportPick[]) => Promise<LocalImportResult | null>;
  onFetchModels: (provider: LlmProviderConfig) => Promise<LlmFetchModelsResult | null>;
  onTestProvider: (provider: LlmProviderConfig, modelId?: string) => Promise<LlmTestResult | null>;
  onOpenExternalUrl: (url: string) => void;
}

export function LlmHubPanel({
  config,
  presets,
  onSaveConfig,
  onDiscoverLocal,
  onImportLocal,
  onFetchModels,
  onTestProvider,
  onOpenExternalUrl,
}: Props) {
  const hub: LlmHubConfig = config.llm_hub ?? {
    providers: [],
    default_model: null,
    audit_model: null,
    fallback_model: null,
    failover_policy: "errors_429_5xx",
    temperature: 0.2,
    max_tokens: 2048,
    reasoning_effort: "off",
  };

  const [selectedId, setSelectedId] = useState<string>(hub.providers[0]?.id ?? "");
  const [providerQuery, setProviderQuery] = useState("");
  const [modelQuery, setModelQuery] = useState("");
  const [newModelInput, setNewModelInput] = useState("");
  const [showKey, setShowKey] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  const [fetchingProviderId, setFetchingProviderId] = useState<string | null>(null);
  const [testingTarget, setTestingTarget] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, LlmTestResult>>({});

  const [presetModalOpen, setPresetModalOpen] = useState(false);
  const [importModalOpen, setImportModalOpen] = useState(false);
  const [scanningLocal, setScanningLocal] = useState(false);
  const [importingLocal, setImportingLocal] = useState(false);
  const [localSources, setLocalSources] = useState<LocalImportSource[]>([]);
  const [selectedPicks, setSelectedPicks] = useState<Record<string, "add" | "replace">>({});
  const [showSkippedBySource, setShowSkippedBySource] = useState<Record<string, boolean>>({});

  const configRef = useRef(config);
  configRef.current = config;
  const hubRef = useRef(hub);
  hubRef.current = hub;
  const discoverSeqRef = useRef(0);
  const fetchModelsSeqRef = useRef(0);
  const testProviderSeqRef = useRef(0);
  const importModalOpenRef = useRef(false);
  importModalOpenRef.current = importModalOpen;

  useEffect(() => {
    return () => {
      importModalOpenRef.current = false;
      discoverSeqRef.current += 1;
      fetchModelsSeqRef.current += 1;
      testProviderSeqRef.current += 1;
    };
  }, []);

  useEffect(() => {
    if (hub.providers.length === 0) {
      if (selectedId) setSelectedId("");
      return;
    }
    if (!hub.providers.some((p) => p.id === selectedId)) {
      setSelectedId(hub.providers[0].id);
    }
  }, [hub.providers, selectedId]);

  useEffect(() => {
    setShowKey(false);
    setModelQuery("");
    setNewModelInput("");
    setConfirmDeleteId(null);
  }, [selectedId]);

  useEscapeLayer(presetModalOpen || importModalOpen, ESCAPE_PRIORITY.MODAL, () => {
    setPresetModalOpen(false);
    setImportModalOpen(false);
  });

  const activeProvider = useMemo(
    () => hub.providers.find((p) => p.id === selectedId) ?? hub.providers[0] ?? null,
    [hub.providers, selectedId]
  );

  const filteredProviders = useMemo(() => {
    const q = providerQuery.trim().toLowerCase();
    if (!q) return hub.providers;
    return hub.providers.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        p.id.toLowerCase().includes(q) ||
        p.base_url.toLowerCase().includes(q)
    );
  }, [hub.providers, providerQuery]);

  const allEnabledModelOptions = useMemo(() => {
    const list: { value: string; label: string }[] = [];
    for (const p of hub.providers) {
      if (!p.enabled) continue;
      for (const m of p.models) {
        if (!m.enabled) continue;
        list.push({ value: `${p.id}::${m.id}`, label: `${p.name} / ${m.id}` });
      }
    }
    return list;
  }, [hub.providers]);

  const mutateHub = (
    updater: (cur: LlmHubConfig) => LlmHubConfig,
    options?: { immediate?: boolean }
  ): Promise<boolean> => {
    const latestConfig = configRef.current;
    const latestHub: LlmHubConfig = latestConfig.llm_hub ?? hubRef.current;
    const nextHub = updater(latestHub);
    const nextConfig: CageConfig = {
      ...latestConfig,
      llm_hub: nextHub,
      ...(nextHub.providers.length === 0
        ? {
            llm: {
              ...latestConfig.llm,
              enabled: false,
              base_url: "",
              model: "",
              api_key: "",
            },
          }
        : {}),
    };
    configRef.current = nextConfig;
    hubRef.current = nextHub;
    return Promise.resolve(onSaveConfig(nextConfig, options)).then((res) => res !== false);
  };

  const clearRefIf = (
    ref: LlmModelRef | null,
    providerId: string,
    modelId?: string
  ): LlmModelRef | null => {
    if (!ref || ref.provider_id !== providerId) return ref;
    if (modelId === undefined || ref.model_id === modelId) return null;
    return ref;
  };

  const firstEnabledRef = (providers: LlmProviderConfig[]): LlmModelRef | null => {
    for (const p of providers) {
      if (!p.enabled) continue;
      const m = p.models.find((x) => x.enabled);
      if (m) return { provider_id: p.id, model_id: m.id };
    }
    return null;
  };

  const updateProvider = (
    id: string,
    patch: Partial<LlmProviderConfig>,
    options?: { immediate?: boolean }
  ): Promise<boolean> =>
    mutateHub((cur) => {
      const nextProviders = cur.providers.map((p) => (p.id === id ? { ...p, ...patch } : p));
      if (patch.enabled === false) {
        return {
          ...cur,
          providers: nextProviders,
          default_model: clearRefIf(cur.default_model, id) ?? firstEnabledRef(nextProviders),
          audit_model: clearRefIf(cur.audit_model, id),
          fallback_model: clearRefIf(cur.fallback_model, id),
        };
      }
      return {
        ...cur,
        providers: nextProviders,
        default_model: cur.default_model ?? firstEnabledRef(nextProviders),
      };
    }, options);

  const handleToggleModelEnabled = (providerId: string, modelId: string, enabled: boolean) => {
    mutateHub((cur) => {
      const nextProviders = cur.providers.map((p) =>
        p.id === providerId
          ? {
              ...p,
              models: p.models.map((x) => (x.id === modelId ? { ...x, enabled } : x)),
            }
          : p
      );
      return {
        ...cur,
        providers: nextProviders,
        default_model: enabled
          ? cur.default_model ?? firstEnabledRef(nextProviders)
          : clearRefIf(cur.default_model, providerId, modelId) ?? firstEnabledRef(nextProviders),
        audit_model: enabled ? cur.audit_model : clearRefIf(cur.audit_model, providerId, modelId),
        fallback_model: enabled
          ? cur.fallback_model
          : clearRefIf(cur.fallback_model, providerId, modelId),
      };
    });
  };

  const handleRemoveModel = (providerId: string, modelId: string) => {
    mutateHub((cur) => {
      const nextProviders = cur.providers.map((p) =>
        p.id === providerId
          ? { ...p, models: p.models.filter((x) => x.id !== modelId) }
          : p
      );
      return {
        ...cur,
        providers: nextProviders,
        default_model:
          clearRefIf(cur.default_model, providerId, modelId) ?? firstEnabledRef(nextProviders),
        audit_model: clearRefIf(cur.audit_model, providerId, modelId),
        fallback_model: clearRefIf(cur.fallback_model, providerId, modelId),
      };
    });
  };

  const handleAddFromPreset = (preset: LlmPresetDef) => {
    let createdId = preset.id;
    mutateHub((cur) => {
      const existingIds = new Set(cur.providers.map((p) => p.id));
      let newId = preset.id;
      let n = 2;
      while (existingIds.has(newId)) {
        newId = `${preset.id}-${n}`;
        n += 1;
      }
      const existingNames = new Set(cur.providers.map((p) => p.name.toLowerCase()));
      let newName = preset.name;
      let k = 2;
      while (existingNames.has(newName.toLowerCase())) {
        newName = `${preset.name} · ${k}`;
        k += 1;
      }
      createdId = newId;
      const created: LlmProviderConfig = {
        id: newId,
        name: newName,
        preset: preset.id,
        protocol: preset.protocol,
        base_url: preset.base_url,
        endpoint_override: "",
        api_key: "",
        enabled: true,
        use_proxy: false,
        timeout_secs: preset.group === "local" ? 180 : 60,
        custom_headers: [],
        models: preset.default_models.map(inferModelItem),
        source_tag: "manual",
        website: preset.website,
      };
      const nextDefault =
        cur.default_model ??
        (created.models[0] ? { provider_id: created.id, model_id: created.models[0].id } : null);
      return {
        ...cur,
        providers: [...cur.providers, created],
        default_model: nextDefault,
      };
    });
    setSelectedId(createdId);
    setShowKey(false);
    setPresetModalOpen(false);
  };

  const handleDeleteProvider = (id: string) => {
    mutateHub((cur) => {
      const nextProviders = cur.providers.filter((p) => p.id !== id);
      return {
        ...cur,
        providers: nextProviders,
        default_model: clearRefIf(cur.default_model, id) ?? firstEnabledRef(nextProviders),
        audit_model: clearRefIf(cur.audit_model, id),
        fallback_model: clearRefIf(cur.fallback_model, id),
      };
    });
    setConfirmDeleteId(null);
  };

  const handleAddManualModel = () => {
    if (!activeProvider) return;
    const raw = newModelInput.trim();
    if (!raw) return;
    const targetId = activeProvider.id;
    const ids = raw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    mutateHub((cur) => {
      const prov = cur.providers.find((p) => p.id === targetId);
      if (!prov) return cur;
      const existing = new Set(prov.models.map((m) => m.id));
      const additions = ids.filter((id) => !existing.has(id)).map(inferModelItem);
      if (additions.length === 0) return cur;
      const nextModels = [...additions, ...prov.models];
      const nextDefault =
        cur.default_model ?? { provider_id: targetId, model_id: additions[0].id };
      return {
        ...cur,
        providers: cur.providers.map((p) =>
          p.id === targetId ? { ...p, models: nextModels } : p
        ),
        default_model: nextDefault,
      };
    });
    setNewModelInput("");
  };

  const handleFetchClick = async (providerOverride?: LlmProviderConfig) => {
    const target = providerOverride ?? activeProvider;
    if (!target) return;
    const targetId = target.id;
    const seq = ++fetchModelsSeqRef.current;
    setFetchingProviderId(targetId);
    try {
      const res = await onFetchModels(target);
      if (fetchModelsSeqRef.current !== seq) return;
      if (res?.ok && res.models.length > 0) {
        mutateHub((cur) => {
          if (!cur.providers.some((p) => p.id === targetId)) return cur;
          const enabledIds = new Set(res.models.filter((m) => m.enabled).map((m) => m.id));
          const firstEnabled = res.models.find((m) => m.enabled) ?? null;
          const reconcileRef = (
            ref: typeof cur.default_model,
            fallbackWhenEmpty: boolean
          ) => {
            if (!ref) {
              return fallbackWhenEmpty && firstEnabled
                ? { provider_id: targetId, model_id: firstEnabled.id }
                : null;
            }
            if (ref.provider_id !== targetId) return ref;
            if (enabledIds.has(ref.model_id)) return ref;
            return firstEnabled ? { provider_id: targetId, model_id: firstEnabled.id } : null;
          };
          return {
            ...cur,
            providers: cur.providers.map((p) =>
              p.id === targetId ? { ...p, models: res.models } : p
            ),
            default_model: reconcileRef(cur.default_model, true),
            audit_model: reconcileRef(cur.audit_model, false),
            fallback_model: reconcileRef(cur.fallback_model, false),
          };
        });
      }
    } finally {
      if (fetchModelsSeqRef.current === seq) {
        setFetchingProviderId(null);
      }
    }
  };

  const handleTestClick = async (modelId?: string, providerOverride?: LlmProviderConfig) => {
    const target = providerOverride ?? activeProvider;
    if (!target) return;
    const targetId = target.id;
    const targetKey = modelId ? `${targetId}::${modelId}` : targetId;
    const seq = ++testProviderSeqRef.current;
    setTestingTarget(targetKey);
    try {
      const res = await onTestProvider(target, modelId);
      if (testProviderSeqRef.current !== seq) return;
      if (res) {
        setTestResults((prev) => ({ ...prev, [targetId]: res }));
        if (res.ok && res.model_id) {
          const testedModelId = res.model_id;
          const latencyMs = res.latency_ms;
          mutateHub((cur) => {
            if (!cur.providers.some((p) => p.id === targetId)) return cur;
            return {
              ...cur,
              providers: cur.providers.map((p) =>
                p.id === targetId
                  ? {
                      ...p,
                      models: p.models.map((m) =>
                        m.id === testedModelId ? { ...m, last_latency_ms: latencyMs } : m
                      ),
                    }
                  : p
              ),
            };
          });
        }
      }
    } finally {
      if (testProviderSeqRef.current === seq) {
        setTestingTarget(null);
      }
    }
  };

  const openImportModal = async () => {
    const seq = ++discoverSeqRef.current;
    importModalOpenRef.current = true;
    setImportModalOpen(true);
    setScanningLocal(true);
    setShowSkippedBySource({});
    try {
      const sources = await onDiscoverLocal();
      if (discoverSeqRef.current !== seq || !importModalOpenRef.current) return;
      setLocalSources(sources);
      const bestByIdentity = new Map<string, { pickKey: string; modelCount: number }>();
      for (const s of sources) {
        for (const it of s.items) {
          if (it.skip_reason || it.off_reason || it.status !== "new") continue;
          const host = it.base_url.replace(/^https?:\/\//i, "").split("/")[0].toLowerCase();
          const sig = `${host}|${it.key_hint}|${it.protocol}`;
          const pickKey = `${s.id}::${it.ref_id}`;
          const prev = bestByIdentity.get(sig);
          if (!prev || it.models.length > prev.modelCount) {
            bestByIdentity.set(sig, { pickKey, modelCount: it.models.length });
          }
        }
      }
      const defaults: Record<string, "add" | "replace"> = {};
      for (const { pickKey } of bestByIdentity.values()) {
        defaults[pickKey] = "add";
      }
      setSelectedPicks(defaults);
    } finally {
      if (discoverSeqRef.current === seq) {
        setScanningLocal(false);
      }
    }
  };

  const handleConfirmImport = async () => {
    const picks: LocalImportPick[] = Object.entries(selectedPicks).map(([key, mode]) => {
      const idx = key.indexOf("::");
      return {
        source_id: key.slice(0, idx),
        ref_id: key.slice(idx + 2),
        mode,
      };
    });
    if (picks.length === 0) return;
    setImportingLocal(true);
    try {
      const res = await onImportLocal(picks);
      if (!importModalOpenRef.current) return;
      if (res && res.imported_count > 0) {
        setImportModalOpen(false);
        const firstAdded = res.config.llm_hub.providers[res.config.llm_hub.providers.length - 1];
        if (firstAdded) setSelectedId(firstAdded.id);
      }
    } finally {
      setImportingLocal(false);
    }
  };

  const activeTest = activeProvider ? testResults[activeProvider.id] : undefined;

  const filteredModels = useMemo(() => {
    if (!activeProvider) return [];
    const q = modelQuery.trim().toLowerCase();
    if (!q) return activeProvider.models;
    return activeProvider.models.filter(
      (m) =>
        m.id.toLowerCase().includes(q) ||
        m.display_name.toLowerCase().includes(q) ||
        m.tags.some((t) => t.toLowerCase().includes(q))
    );
  }, [activeProvider, modelQuery]);

  const previewModel =
    activeProvider?.models.find((m) => m.enabled)?.id ??
    activeProvider?.models[0]?.id ??
    "model-id";

  return (
    <div className="llm-hub-wrap">
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
            flexWrap: "wrap",
          }}
        >
          <div style={{ fontWeight: 600, fontSize: 13.5, display: "flex", alignItems: "center", gap: 7 }}>
            <Sparkles size={14} style={{ color: "var(--accent)" }} />
            <span>模型路由</span>
          </div>

          <div style={{ display: "flex", gap: 7, flexWrap: "wrap" }}>
            <button
              className="btn sm"
              style={{
                borderColor: "var(--accent-border)",
                background: "var(--accent-soft)",
                color: "var(--accent)",
              }}
              onClick={openImportModal}
            >
              <Download size={12} />
              <span>从本机导入</span>
            </button>
            <button className="btn primary sm" onClick={() => setPresetModalOpen(true)}>
              <Plus size={12} />
              <span>添加服务商</span>
            </button>
          </div>
        </div>

        <div className="llm-routing-grid">
          <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            <span className="muted" style={{ fontSize: 11.5 }}>
              默认模型
            </span>
            <MacPopUpButton
              value={encodeRef(hub.default_model)}
              onChange={(v) => mutateHub((cur) => ({ ...cur, default_model: decodeRef(v) }))}
              options={[
                { value: "", label: "未指定" },
                ...allEnabledModelOptions,
              ]}
            />
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            <span className="muted" style={{ fontSize: 11.5 }}>
              审计模型
            </span>
            <MacPopUpButton
              value={encodeRef(hub.audit_model)}
              onChange={(v) => mutateHub((cur) => ({ ...cur, audit_model: decodeRef(v) }))}
              options={[
                { value: "", label: "跟随默认" },
                ...allEnabledModelOptions,
              ]}
            />
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            <span className="muted" style={{ fontSize: 11.5 }}>
              备用模型
            </span>
            <MacPopUpButton
              value={encodeRef(hub.fallback_model)}
              onChange={(v) => mutateHub((cur) => ({ ...cur, fallback_model: decodeRef(v) }))}
              options={[
                { value: "", label: "不使用" },
                ...allEnabledModelOptions,
              ]}
            />
          </div>
        </div>
      </div>

      {hub.providers.length === 0 ? (
        <div
          className="card"
          style={{
            padding: "36px 24px",
            textAlign: "center",
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            gap: 10,
          }}
        >
          <Sparkles size={24} style={{ color: "var(--accent)", opacity: 0.9 }} />
          <div style={{ fontWeight: 600, fontSize: 14 }}>尚未配置模型服务</div>
          <div style={{ display: "flex", gap: 8, marginTop: 4, flexWrap: "wrap", justifyContent: "center" }}>
            <button className="btn primary" onClick={openImportModal}>
              <Download size={13} /> 从本机导入
            </button>
            <button className="btn" onClick={() => setPresetModalOpen(true)}>
              <Plus size={13} /> 添加服务商
            </button>
          </div>
        </div>
      ) : (
        <div className="llm-master-detail">
          <div className="llm-sidebar-card">
            <div style={{ position: "relative" }}>
              <Search
                size={12}
                className="muted"
                style={{ position: "absolute", left: 9, top: "50%", transform: "translateY(-50%)" }}
              />
              <input
                className="mac-input"
                style={{ width: "100%", paddingLeft: 27, fontSize: 12 }}
                placeholder="搜索服务商..."
                value={providerQuery}
                onChange={(e) => setProviderQuery(e.target.value)}
              />
            </div>

            <div className="llm-provider-list">
              {filteredProviders.map((p) => {
                const isSelected = activeProvider?.id === p.id;
                const enabledModels = p.models.filter((m) => m.enabled).length;
                const originBadge = SOURCE_LABELS[p.source_tag];
                const isLocal = p.base_url.includes("127.0.0.1") || p.base_url.includes("localhost");
                const ready = p.enabled && Boolean(p.base_url.trim()) && (isLocal || Boolean(p.api_key.trim()));
                const selectProvider = () => {
                  setSelectedId(p.id);
                  setShowKey(false);
                  setModelQuery("");
                  setNewModelInput("");
                  setConfirmDeleteId(null);
                };
                return (
                  <div
                    key={p.id}
                    className={`llm-provider-item ${isSelected ? "active" : ""}`}
                    onClick={selectProvider}
                    {...clickableRowProps(selectProvider)}
                  >
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                        <span className={`dot ${ready ? "emerald" : "muted"}`} />
                        <span className="truncate" style={{ fontWeight: 500, fontSize: 12.5 }}>
                          {p.name}
                        </span>
                      </div>
                      <div
                        className="muted"
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: 5,
                          fontSize: 10.5,
                          marginTop: 3,
                        }}
                      >
                        <span className="mono">{PROTOCOL_SHORT[p.protocol] ?? p.protocol}</span>
                        <span>·</span>
                        <span>{enabledModels} 模型</span>
                        {originBadge && (
                          <>
                            <span>·</span>
                            <span style={{ color: "var(--accent)" }}>{originBadge}</span>
                          </>
                        )}
                      </div>
                    </div>
                    <div onClick={(e) => e.stopPropagation()}>
                      <MacToggle
                        checked={p.enabled}
                        onChange={(v) => updateProvider(p.id, { enabled: v })}
                        ariaLabel={`启用 ${p.name}`}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {activeProvider && (
            <LlmProviderDetailPane
              key={activeProvider.id}
              hub={hub}
              activeProvider={activeProvider}
              activeTest={activeTest}
              filteredModels={filteredModels}
              previewModel={previewModel}
              showKey={showKey}
              setShowKey={setShowKey}
              showAdvanced={showAdvanced}
              setShowAdvanced={setShowAdvanced}
              confirmDeleteId={confirmDeleteId}
              setConfirmDeleteId={setConfirmDeleteId}
              newModelInput={newModelInput}
              setNewModelInput={setNewModelInput}
              modelQuery={modelQuery}
              setModelQuery={setModelQuery}
              fetchingModels={fetchingProviderId === activeProvider.id}
              testingTarget={testingTarget}
              mutateHub={mutateHub}
              updateProvider={updateProvider}
              onToggleModelEnabled={handleToggleModelEnabled}
              onRemoveModel={handleRemoveModel}
              onTestClick={handleTestClick}
              onDismissTestResult={(pid) =>
                setTestResults((prev) => {
                  const copy = { ...prev };
                  delete copy[pid];
                  return copy;
                })
              }
              onFetchClick={handleFetchClick}
              onAddManualModel={handleAddManualModel}
              onDeleteProvider={handleDeleteProvider}
              onOpenExternalUrl={onOpenExternalUrl}
            />
          )}
        </div>
      )}

      {presetModalOpen && (
        <LlmPresetPickerModal
          presets={presets}
          onClose={() => setPresetModalOpen(false)}
          onSelectPreset={handleAddFromPreset}
        />
      )}

      {importModalOpen && (
        <LlmLocalImportModal
          scanningLocal={scanningLocal}
          importingLocal={importingLocal}
          localSources={localSources}
          selectedPicks={selectedPicks}
          setSelectedPicks={setSelectedPicks}
          showSkippedBySource={showSkippedBySource}
          setShowSkippedBySource={setShowSkippedBySource}
          onRescan={openImportModal}
          onConfirmImport={handleConfirmImport}
          onClose={() => setImportModalOpen(false)}
        />
      )}
    </div>
  );
}
