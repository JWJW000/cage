import { useEffect, useMemo, useState } from "react";
import {
  Check,
  ChevronDown,
  ChevronRight,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  Plus,
  RefreshCw,
  Search,
  Sparkles,
  Trash2,
  X,
  Zap,
} from "lucide-react";
import { MacPopUpButton } from "./ui/MacPopUpButton";
import { MacToggle } from "./ui/MacToggle";
import { ESCAPE_PRIORITY, useEscapeLayer } from "./ui/escapeStack";
import { SegmentedControl } from "./ui/SegmentedControl";
import type {
  CageConfig,
  LlmFetchModelsResult,
  LlmHubConfig,
  LlmModelItem,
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
  onSaveConfig: (next: CageConfig) => void;
  onDiscoverLocal: () => Promise<LocalImportSource[]>;
  onImportLocal: (picks: LocalImportPick[]) => Promise<LocalImportResult | null>;
  onFetchModels: (provider: LlmProviderConfig) => Promise<LlmFetchModelsResult | null>;
  onTestProvider: (provider: LlmProviderConfig, modelId?: string) => Promise<LlmTestResult | null>;
  onOpenExternalUrl: (url: string) => void;
}

const PROTOCOL_OPTIONS = [
  { value: "openai_chat", label: "OpenAI Chat" },
  { value: "openai_responses", label: "OpenAI Responses" },
  { value: "anthropic", label: "Anthropic Messages" },
  { value: "gemini", label: "Google Gemini" },
];

const PROTOCOL_SHORT: Record<string, string> = {
  openai_chat: "OpenAI",
  openai_responses: "Resp",
  anthropic: "Claude",
  gemini: "Gemini",
};

const SOURCE_LABELS: Record<string, string> = {
  "import:magpie": "Magpie",
  "import:alma": "Alma",
  "import:cc-switch": "CC Switch",
  "import:claude-code": "Claude",
  "import:codex": "Codex",
  "import:opencode": "OpenCode",
  "import:local-engines": "本地探测",
  "import:env": "环境变量",
  migrated: "旧版迁移",
};

const TAG_META: Record<string, { label: string; tone: string }> = {
  reasoning: { label: "推理", tone: "indigo" },
  fast: { label: "快速", tone: "emerald" },
  vision: { label: "视觉", tone: "accent" },
  local: { label: "本地", tone: "muted" },
  free: { label: "免费", tone: "amber" },
};

const PRESET_GROUPS: { id: string; title: string }[] = [
  { id: "domestic", title: "国内" },
  { id: "global", title: "国际" },
  { id: "local", title: "本地" },
  { id: "relay", title: "聚合与中转" },
];

function hasVersionSegment(base: string): boolean {
  const trimmed = base.replace(/\/+$/, "");
  const last = trimmed.split("/").pop() ?? "";
  if (last.startsWith("v") && last.length >= 2 && /[0-9]/.test(last[1])) {
    return true;
  }
  return trimmed.endsWith("/v1beta/openai") || trimmed.endsWith("/api/v3");
}

function previewChatEndpoint(p: LlmProviderConfig, modelId: string): string {
  const ov = p.endpoint_override.trim();
  if (ov) return ov.replace("{model}", modelId || "{model}");
  const raw = p.base_url.trim();
  if (!raw) return "未填写 API 地址";
  if (raw.endsWith("#")) {
    return raw.slice(0, -1).trim().replace("{model}", modelId || "{model}");
  }
  const base = raw.replace(/\/+$/, "");
  if (p.protocol === "anthropic") {
    if (base.endsWith("/messages")) return base;
    return base.endsWith("/v1") ? `${base}/messages` : `${base}/v1/messages`;
  }
  if (p.protocol === "openai_responses") {
    if (base.endsWith("/responses")) return base;
    return hasVersionSegment(base) ? `${base}/responses` : `${base}/v1/responses`;
  }
  if (p.protocol === "gemini") {
    const m = modelId || "{model}";
    if (base.endsWith(":generateContent")) return base;
    return base.endsWith("/v1beta") || base.endsWith("/v1")
      ? `${base}/models/${m}:generateContent`
      : `${base}/v1beta/models/${m}:generateContent`;
  }
  if (base.endsWith("/chat/completions")) return base;
  return hasVersionSegment(base) ? `${base}/chat/completions` : `${base}/v1/chat/completions`;
}

function inferModelItem(id: string): LlmModelItem {
  const clean = id.trim();
  const lc = clean.toLowerCase();
  const tags: string[] = [];
  if (
    lc.includes("reasoner") ||
    lc.includes("-r1") ||
    lc.includes(":r1") ||
    /^(o1|o3|o4)/.test(lc) ||
    lc.includes("thinking")
  ) {
    tags.push("reasoning");
  }
  if (/(flash|mini|haiku|air|turbo|lite)/.test(lc)) tags.push("fast");
  if (/(vision|-vl|gpt-4o|gpt-4\.1|gpt-5|claude-3\.5|claude-3\.7|claude-4|claude-sonnet-4|claude-opus-4|gemini-2)/.test(lc)) {
    tags.push("vision");
  }
  if (lc.includes(":free") || lc.includes("glm-4.5-flash")) tags.push("free");
  if (lc.includes(":") && !lc.includes(":free")) tags.push("local");

  let context_k: number | null = null;
  if (lc.includes("gemini-2") || lc.includes("gpt-4.1")) context_k = 1000;
  else if (lc.includes("claude") || lc.includes("kimi-k2")) context_k = 200;
  else if (/(deepseek|gpt-4o|gpt-5|glm-4\.5|glm-5|qwen|128k)/.test(lc)) context_k = 128;

  return {
    id: clean,
    display_name: clean,
    enabled: true,
    tags,
    context_k,
    last_latency_ms: null,
  };
}

function encodeRef(r: LlmModelRef | null): string {
  return r && r.provider_id && r.model_id ? `${r.provider_id}::${r.model_id}` : "";
}

function decodeRef(raw: string): LlmModelRef | null {
  if (!raw) return null;
  const idx = raw.indexOf("::");
  if (idx <= 0) return null;
  return { provider_id: raw.slice(0, idx), model_id: raw.slice(idx + 2) };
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

  const [fetchingModels, setFetchingModels] = useState(false);
  const [testingTarget, setTestingTarget] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, LlmTestResult>>({});

  // Modals: Preset Picker & Magpie-style Local Import
  const [presetModalOpen, setPresetModalOpen] = useState(false);
  const [importModalOpen, setImportModalOpen] = useState(false);
  const [scanningLocal, setScanningLocal] = useState(false);
  const [importingLocal, setImportingLocal] = useState(false);
  const [localSources, setLocalSources] = useState<LocalImportSource[]>([]);
  const [selectedPicks, setSelectedPicks] = useState<Record<string, "add" | "replace">>({});
  const [showSkippedBySource, setShowSkippedBySource] = useState<Record<string, boolean>>({});

  // Keep selectedId valid when providers change
  useEffect(() => {
    if (hub.providers.length === 0) {
      if (selectedId) setSelectedId("");
      return;
    }
    if (!hub.providers.some((p) => p.id === selectedId)) {
      setSelectedId(hub.providers[0].id);
    }
  }, [hub.providers, selectedId]);

  // Esc closes open modals via LIFO escape stack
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

  const updateHub = (nextHub: LlmHubConfig) => {
    onSaveConfig({
      ...config,
      llm_hub: nextHub,
    });
  };

  const updateProvider = (id: string, patch: Partial<LlmProviderConfig>) => {
    updateHub({
      ...hub,
      providers: hub.providers.map((p) => (p.id === id ? { ...p, ...patch } : p)),
    });
  };

  const handleAddFromPreset = (preset: LlmPresetDef) => {
    const existingIds = new Set(hub.providers.map((p) => p.id));
    let newId = preset.id;
    let n = 2;
    while (existingIds.has(newId)) {
      newId = `${preset.id}-${n}`;
      n += 1;
    }
    const existingNames = new Set(hub.providers.map((p) => p.name.toLowerCase()));
    let newName = preset.name;
    let k = 2;
    while (existingNames.has(newName.toLowerCase())) {
      newName = `${preset.name} · ${k}`;
      k += 1;
    }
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
      hub.default_model ??
      (created.models[0] ? { provider_id: created.id, model_id: created.models[0].id } : null);
    updateHub({
      ...hub,
      providers: [...hub.providers, created],
      default_model: nextDefault,
    });
    setSelectedId(created.id);
    setShowKey(false);
    setPresetModalOpen(false);
  };

  const handleDeleteProvider = (id: string) => {
    const nextProviders = hub.providers.filter((p) => p.id !== id);
    const clearIf = (ref: LlmModelRef | null) => (ref?.provider_id === id ? null : ref);
    updateHub({
      ...hub,
      providers: nextProviders,
      default_model: clearIf(hub.default_model),
      audit_model: clearIf(hub.audit_model),
      fallback_model: clearIf(hub.fallback_model),
    });
    setConfirmDeleteId(null);
  };

  const handleAddManualModel = () => {
    if (!activeProvider) return;
    const raw = newModelInput.trim();
    if (!raw) return;
    const ids = raw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const existing = new Set(activeProvider.models.map((m) => m.id));
    const additions = ids.filter((id) => !existing.has(id)).map(inferModelItem);
    if (additions.length === 0) {
      setNewModelInput("");
      return;
    }
    const nextModels = [...additions, ...activeProvider.models];
    const nextDefault =
      hub.default_model ??
      { provider_id: activeProvider.id, model_id: additions[0].id };
    updateHub({
      ...hub,
      providers: hub.providers.map((p) =>
        p.id === activeProvider.id ? { ...p, models: nextModels } : p
      ),
      default_model: nextDefault,
    });
    setNewModelInput("");
  };

  const handleFetchClick = async () => {
    if (!activeProvider) return;
    setFetchingModels(true);
    try {
      const res = await onFetchModels(activeProvider);
      if (res?.ok && res.models.length > 0) {
        const nextDefault =
          hub.default_model ??
          (res.models.find((m) => m.enabled)
            ? { provider_id: activeProvider.id, model_id: res.models.find((m) => m.enabled)!.id }
            : null);
        updateHub({
          ...hub,
          providers: hub.providers.map((p) =>
            p.id === activeProvider.id ? { ...p, models: res.models } : p
          ),
          default_model: nextDefault,
        });
      }
    } finally {
      setFetchingModels(false);
    }
  };

  const handleTestClick = async (modelId?: string) => {
    if (!activeProvider) return;
    const targetKey = modelId ? `${activeProvider.id}::${modelId}` : activeProvider.id;
    setTestingTarget(targetKey);
    try {
      const res = await onTestProvider(activeProvider, modelId);
      if (res) {
        setTestResults((prev) => ({ ...prev, [activeProvider.id]: res }));
        if (res.ok && res.model_id) {
          updateProvider(activeProvider.id, {
            models: activeProvider.models.map((m) =>
              m.id === res.model_id ? { ...m, last_latency_ms: res.latency_ms } : m
            ),
          });
        }
      }
    } finally {
      setTestingTarget(null);
    }
  };

  const openImportModal = async () => {
    setImportModalOpen(true);
    setScanningLocal(true);
    setShowSkippedBySource({});
    try {
      const sources = await onDiscoverLocal();
      setLocalSources(sources);
      // Cross-source dedupe for auto-selection: when multiple apps hold the same
      // (host, key_hint, protocol), auto-check the one with the richest model list.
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
      setScanningLocal(false);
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
      if (res && res.imported_count > 0) {
        setImportModalOpen(false);
        const firstAdded = res.config.llm_hub.providers[res.config.llm_hub.providers.length - 1];
        if (firstAdded) setSelectedId(firstAdded.id);
      }
    } finally {
      setImportingLocal(false);
    }
  };

  const selectedPickCount = Object.keys(selectedPicks).length;
  const foundSourceCount = localSources.filter((s) => s.found).length;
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
      {/* Top Action & Role Routing Card */}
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

        {/* 3-Role Routing Bar */}
        <div className="llm-routing-grid">
          <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            <span className="muted" style={{ fontSize: 11.5 }}>
              默认模型
            </span>
            <MacPopUpButton
              value={encodeRef(hub.default_model)}
              onChange={(v) => updateHub({ ...hub, default_model: decodeRef(v) })}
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
              onChange={(v) => updateHub({ ...hub, audit_model: decodeRef(v) })}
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
              onChange={(v) => updateHub({ ...hub, fallback_model: decodeRef(v) })}
              options={[
                { value: "", label: "不使用" },
                ...allEnabledModelOptions,
              ]}
            />
          </div>
        </div>
      </div>

      {/* Master-Detail Main Workspace */}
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
          {/* Left Provider List */}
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
                return (
                  <div
                    key={p.id}
                    className={`llm-provider-item ${isSelected ? "active" : ""}`}
                    onClick={() => {
                      setSelectedId(p.id);
                      setShowKey(false);
                      setModelQuery("");
                      setConfirmDeleteId(null);
                    }}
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
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Right Active Provider Detail Editor */}
          {activeProvider && (
            <div className="llm-detail-pane">
              {/* Detail Header & Connection Test */}
              <div className="inset-group">
                <div className="list-row" style={{ gap: 10, flexWrap: "wrap" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flex: "1 1 200px", minWidth: 0 }}>
                    <input
                      className="mac-input"
                      style={{ fontWeight: 600, fontSize: 13.5, width: "min(200px, 100%)" }}
                      value={activeProvider.name}
                      onChange={(e) => updateProvider(activeProvider.id, { name: e.target.value })}
                    />
                    <MacPopUpButton
                      value={activeProvider.protocol}
                      onChange={(proto) => updateProvider(activeProvider.id, { protocol: proto })}
                      options={PROTOCOL_OPTIONS}
                    />
                  </div>

                  <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                    <button
                      className="btn sm"
                      disabled={testingTarget !== null}
                      onClick={() => handleTestClick()}
                    >
                      <Zap
                        size={12}
                        className={testingTarget === activeProvider.id ? "spin" : ""}
                      />
                      <span>{testingTarget === activeProvider.id ? "测试中..." : "测试连通"}</span>
                    </button>

                    {activeProvider.website && (
                      <button
                        className="icon-btn"
                        title="打开服务商控制台"
                        onClick={() => onOpenExternalUrl(activeProvider.website)}
                      >
                        <ExternalLink size={13} />
                      </button>
                    )}

                    {confirmDeleteId === activeProvider.id ? (
                      <div style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                        <button
                          type="button"
                          className="btn ghost sm"
                          onClick={() => setConfirmDeleteId(null)}
                        >
                          取消
                        </button>
                        <button
                          type="button"
                          className="btn danger sm"
                          onClick={() => handleDeleteProvider(activeProvider.id)}
                        >
                          确认删除
                        </button>
                      </div>
                    ) : (
                      <button
                        className="icon-btn"
                        title="删除此服务商"
                        onClick={() => setConfirmDeleteId(activeProvider.id)}
                      >
                        <Trash2 size={13} />
                      </button>
                    )}
                  </div>
                </div>

                {/* Live Connectivity Diagnostic Banner */}
                {activeTest && (
                  <div
                    className="list-row"
                    style={{
                      padding: "9px 14px",
                      background: activeTest.ok ? "var(--emerald-soft)" : "var(--coral-soft)",
                      flexDirection: "column",
                      alignItems: "stretch",
                      gap: 3,
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                      <span
                        style={{
                          fontWeight: 600,
                          fontSize: 12,
                          color: activeTest.ok ? "var(--emerald)" : "var(--coral)",
                        }}
                      >
                        {activeTest.ok
                          ? `✓ ${activeTest.model_id} 连通成功 · HTTP ${activeTest.http_status} · ${activeTest.latency_ms} ms`
                          : `✕ 连通失败${activeTest.http_status ? ` · HTTP ${activeTest.http_status}` : ""} · ${activeTest.error ?? "未知错误"}`}
                      </span>
                      <button
                        className="icon-btn"
                        onClick={() =>
                          setTestResults((prev) => {
                            const copy = { ...prev };
                            delete copy[activeProvider.id];
                            return copy;
                          })
                        }
                      >
                        <X size={11} />
                      </button>
                    </div>
                    <div className="muted" style={{ fontSize: 11.5 }}>
                      {activeTest.diagnostic_hint}
                      {activeTest.ok && activeTest.reply_preview
                        ? ` · ${activeTest.reply_preview}`
                        : ""}
                    </div>
                  </div>
                )}

                {/* Base URL + Live Resolved Endpoint Preview */}
                <div
                  className="list-row"
                  style={{ flexDirection: "column", alignItems: "stretch", gap: 7, padding: "11px 14px" }}
                >
                  <div style={{ fontWeight: 500 }}>API 地址</div>
                  <input
                    className="mac-input mono"
                    style={{ width: "100%" }}
                    placeholder="https://api.deepseek.com/v1"
                    title="末尾加 # 可强制原样请求，不自动追加路径"
                    value={activeProvider.base_url}
                    onChange={(e) => updateProvider(activeProvider.id, { base_url: e.target.value })}
                  />
                  <div className="llm-endpoint-preview">
                    POST {previewChatEndpoint(activeProvider, previewModel)}
                  </div>
                </div>

                {/* API Key with Show/Hide */}
                <div
                  className="list-row"
                  style={{ flexDirection: "column", alignItems: "stretch", gap: 7, padding: "11px 14px" }}
                >
                  <div style={{ fontWeight: 500 }}>API Key</div>
                  <div style={{ display: "flex", gap: 6 }}>
                    <input
                      className="mac-input mono"
                      style={{ flex: 1, minWidth: 0 }}
                      type={showKey ? "text" : "password"}
                      placeholder={
                        activeProvider.preset === "ollama" || activeProvider.preset === "lmstudio"
                          ? "本地服务可留空"
                          : "sk-... 或 $API_KEY"
                      }
                      value={activeProvider.api_key}
                      onChange={(e) => updateProvider(activeProvider.id, { api_key: e.target.value })}
                    />
                    <button
                      className="icon-btn"
                      title={showKey ? "隐藏" : "显示"}
                      onClick={() => setShowKey((v) => !v)}
                    >
                      {showKey ? <EyeOff size={13} /> : <Eye size={13} />}
                    </button>
                  </div>
                </div>
              </div>

              {/* Models Management Section */}
              <div>
                <div
                  className="group-caption"
                  style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}
                >
                  <span>
                    模型 · {activeProvider.models.filter((m) => m.enabled).length} /{" "}
                    {activeProvider.models.length}
                  </span>
                  <button
                    className="btn sm"
                    disabled={fetchingModels}
                    onClick={handleFetchClick}
                  >
                    <RefreshCw size={11} className={fetchingModels ? "spin" : ""} />
                    <span>{fetchingModels ? "同步中..." : "同步模型"}</span>
                  </button>
                </div>

                <div className="inset-group">
                  {/* Manual add + filter row */}
                  <div className="list-row" style={{ gap: 8, flexWrap: "wrap" }}>
                    <input
                      className="mac-input mono"
                      style={{ flex: "1 1 180px", minWidth: 0 }}
                      placeholder="添加模型 ID，逗号分隔"
                      value={newModelInput}
                      onChange={(e) => setNewModelInput(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") handleAddManualModel();
                      }}
                    />
                    <button
                      className="btn sm"
                      disabled={!newModelInput.trim()}
                      onClick={handleAddManualModel}
                    >
                      <Plus size={12} /> 添加
                    </button>
                    {activeProvider.models.length > 5 && (
                      <input
                        className="mac-input"
                        style={{ width: 140 }}
                        placeholder="筛选..."
                        value={modelQuery}
                        onChange={(e) => setModelQuery(e.target.value)}
                      />
                    )}
                  </div>

                  {/* Scrollable Models List */}
                  <div className="llm-model-scroll">
                    {filteredModels.length === 0 ? (
                      <div className="list-row muted" style={{ justifyContent: "center", padding: 20 }}>
                        暂无模型
                      </div>
                    ) : (
                      filteredModels.map((m) => {
                        const isDefault =
                          hub.default_model?.provider_id === activeProvider.id &&
                          hub.default_model?.model_id === m.id;
                        const testKey = `${activeProvider.id}::${m.id}`;
                        return (
                          <div key={m.id} className="list-row" style={{ gap: 8, padding: "8px 14px" }}>
                            <div style={{ minWidth: 0, flex: 1 }}>
                              <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                                <span className="mono truncate" style={{ fontSize: 12.5, fontWeight: 500 }}>
                                  {m.id}
                                </span>
                                {m.tags.map((t) => {
                                  const meta = TAG_META[t] ?? { label: t, tone: "muted" };
                                  return (
                                    <span key={t} className={`tag ${meta.tone}`} style={{ fontSize: 10 }}>
                                      {meta.label}
                                    </span>
                                  );
                                })}
                                {m.context_k && (
                                  <span className="muted mono" style={{ fontSize: 10.5 }}>
                                    {m.context_k >= 1000 ? `${m.context_k / 1000}M` : `${m.context_k}K`}
                                  </span>
                                )}
                                {m.last_latency_ms != null && (
                                  <span className="mono" style={{ fontSize: 10.5, color: "var(--emerald)" }}>
                                    {m.last_latency_ms}ms
                                  </span>
                                )}
                              </div>
                            </div>

                            <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                              <button
                                className="btn ghost sm"
                                disabled={testingTarget !== null}
                                onClick={() => handleTestClick(m.id)}
                                title="测试此模型连通与延迟"
                              >
                                <Zap size={11} className={testingTarget === testKey ? "spin" : ""} />
                              </button>
                              {isDefault ? (
                                <span className="tag emerald" style={{ fontSize: 10.5 }}>
                                  <Check size={10} /> 默认
                                </span>
                              ) : (
                                <button
                                  className="btn ghost sm"
                                  onClick={() =>
                                    updateHub({
                                      ...hub,
                                      default_model: {
                                        provider_id: activeProvider.id,
                                        model_id: m.id,
                                      },
                                    })
                                  }
                                >
                                  设为默认
                                </button>
                              )}
                              <MacToggle
                                checked={m.enabled}
                                onChange={(v) =>
                                  updateProvider(activeProvider.id, {
                                    models: activeProvider.models.map((x) =>
                                      x.id === m.id ? { ...x, enabled: v } : x
                                    ),
                                  })
                                }
                              />
                              <button
                                className="icon-btn"
                                title="移除模型"
                                onClick={() =>
                                  updateProvider(activeProvider.id, {
                                    models: activeProvider.models.filter((x) => x.id !== m.id),
                                  })
                                }
                              >
                                <X size={12} />
                              </button>
                            </div>
                          </div>
                        );
                      })
                    )}
                  </div>
                </div>
              </div>

              {/* Collapsible Advanced Options */}
              <div className="inset-group">
                <button
                  className="list-row clickable"
                  style={{
                    width: "100%",
                    border: "none",
                    background: "transparent",
                    color: "inherit",
                    textAlign: "left",
                  }}
                  onClick={() => setShowAdvanced((v) => !v)}
                >
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontWeight: 500 }}>
                    {showAdvanced ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                    <span>高级设置</span>
                  </span>
                  <span className="muted mono" style={{ fontSize: 11 }}>
                    {activeProvider.use_proxy ? "代理" : "直连"} · {activeProvider.timeout_secs}s
                    {activeProvider.custom_headers.length > 0
                      ? ` · ${activeProvider.custom_headers.length} 头`
                      : ""}
                  </span>
                </button>

                {showAdvanced && (
                  <>
                    <div className="list-row">
                      <div style={{ fontWeight: 500 }}>使用系统代理</div>
                      <MacToggle
                        checked={activeProvider.use_proxy}
                        onChange={(v) => updateProvider(activeProvider.id, { use_proxy: v })}
                      />
                    </div>

                    <div className="list-row" style={{ flexWrap: "wrap" }}>
                      <div style={{ fontWeight: 500 }}>超时时间</div>
                      <div style={{ display: "flex", alignItems: "center", gap: 5 }}>
                        {[60, 120, 180, 300].map((sec) => (
                          <button
                            key={sec}
                            className={`btn sm ${activeProvider.timeout_secs === sec ? "primary" : "ghost"}`}
                            onClick={() => updateProvider(activeProvider.id, { timeout_secs: sec })}
                          >
                            {sec}s
                          </button>
                        ))}
                      </div>
                    </div>

                    <div
                      className="list-row"
                      style={{ flexDirection: "column", alignItems: "stretch", gap: 8, padding: "11px 14px" }}
                    >
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                        <div style={{ fontWeight: 500 }}>自定义请求头</div>
                        <button
                          className="btn sm"
                          onClick={() =>
                            updateProvider(activeProvider.id, {
                              custom_headers: [...activeProvider.custom_headers, { key: "", value: "" }],
                            })
                          }
                        >
                          <Plus size={11} /> 添加
                        </button>
                      </div>
                      {activeProvider.custom_headers.map((h, idx) => (
                        <div key={idx} style={{ display: "flex", gap: 6 }}>
                          <input
                            className="mac-input mono"
                            style={{ flex: 1 }}
                            placeholder="Header"
                            value={h.key}
                            onChange={(e) => {
                              const next = activeProvider.custom_headers.map((item, i) =>
                                i === idx ? { ...item, key: e.target.value } : item
                              );
                              updateProvider(activeProvider.id, { custom_headers: next });
                            }}
                          />
                          <input
                            className="mac-input mono"
                            style={{ flex: 1 }}
                            placeholder="Value"
                            value={h.value}
                            onChange={(e) => {
                              const next = activeProvider.custom_headers.map((item, i) =>
                                i === idx ? { ...item, value: e.target.value } : item
                              );
                              updateProvider(activeProvider.id, { custom_headers: next });
                            }}
                          />
                          <button
                            className="icon-btn"
                            onClick={() =>
                              updateProvider(activeProvider.id, {
                                custom_headers: activeProvider.custom_headers.filter((_, i) => i !== idx),
                              })
                            }
                          >
                            <X size={12} />
                          </button>
                        </div>
                      ))}
                    </div>

                    {/* Global Sampling & Failover Controls */}
                    <div className="list-row" style={{ flexWrap: "wrap", gap: 10 }}>
                      <div style={{ fontWeight: 500 }}>推理强度</div>
                      <SegmentedControl
                        value={hub.reasoning_effort}
                        onChange={(v) => updateHub({ ...hub, reasoning_effort: v })}
                        options={[
                          { value: "off", label: "关闭" },
                          { value: "low", label: "低" },
                          { value: "medium", label: "中" },
                          { value: "high", label: "高" },
                        ]}
                      />
                    </div>

                    <div className="list-row" style={{ flexWrap: "wrap", gap: 10 }}>
                      <div style={{ fontWeight: 500 }}>故障降级</div>
                      <SegmentedControl
                        value={hub.failover_policy}
                        onChange={(v) => updateHub({ ...hub, failover_policy: v })}
                        options={[
                          { value: "errors_429_5xx", label: "429 / 5xx / 超时" },
                          { value: "any_error", label: "任意错误" },
                          { value: "off", label: "关闭" },
                        ]}
                      />
                    </div>

                    <div className="list-row" style={{ flexWrap: "wrap", gap: 12 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                        <span style={{ fontWeight: 500 }}>采样温度</span>
                        <input
                          type="number"
                          step="0.1"
                          min="0"
                          max="2"
                          className="mac-input mono"
                          style={{ width: 68, textAlign: "right" }}
                          value={hub.temperature}
                          onChange={(e) => {
                            const v = parseFloat(e.target.value);
                            if (!Number.isNaN(v) && v >= 0 && v <= 2) {
                              updateHub({ ...hub, temperature: v });
                            }
                          }}
                        />
                      </div>
                      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                        <span style={{ fontWeight: 500 }}>最大输出</span>
                        <input
                          type="number"
                          step="256"
                          min="256"
                          max="32768"
                          className="mac-input mono"
                          style={{ width: 88, textAlign: "right" }}
                          value={hub.max_tokens}
                          onChange={(e) => {
                            const v = parseInt(e.target.value, 10);
                            if (!Number.isNaN(v) && v >= 256) {
                              updateHub({ ...hub, max_tokens: v });
                            }
                          }}
                        />
                      </div>
                    </div>
                  </>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Modal 1: Preset Picker */}
      {presetModalOpen && (
        <div className="modal-backdrop" onClick={() => setPresetModalOpen(false)}>
          <div className="modal-sheet" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div style={{ fontWeight: 600, fontSize: 14 }}>添加服务商</div>
              <button className="icon-btn" onClick={() => setPresetModalOpen(false)}>
                <X size={14} />
              </button>
            </div>
            <div className="modal-body">
              {PRESET_GROUPS.map((grp) => {
                const items = presets.filter((p) => p.group === grp.id);
                if (items.length === 0) return null;
                return (
                  <div key={grp.id} style={{ display: "flex", flexDirection: "column", gap: 7 }}>
                    <div className="group-caption" style={{ marginBottom: 0 }}>
                      {grp.title}
                    </div>
                    <div className="preset-grid">
                      {items.map((pr) => (
                        <button
                          key={pr.id}
                          className="preset-tile"
                          onClick={() => handleAddFromPreset(pr)}
                        >
                          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                            <strong style={{ fontSize: 12.5 }}>{pr.name}</strong>
                            <span className="tag muted" style={{ fontSize: 10 }}>
                              {PROTOCOL_SHORT[pr.protocol] ?? pr.protocol}
                            </span>
                          </div>
                          <div className="muted mono truncate" style={{ fontSize: 10.5 }}>
                            {pr.base_url.replace(/^https?:\/\//, "")}
                          </div>
                        </button>
                      ))}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* Modal 2: Magpie-Style One-Click Local Discovery & Safe Import */}
      {importModalOpen && (
        <div className="modal-backdrop" onClick={() => setImportModalOpen(false)}>
          <div className="modal-sheet" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div style={{ fontWeight: 600, fontSize: 14 }}>从本机导入</div>
              <button className="icon-btn" onClick={() => setImportModalOpen(false)}>
                <X size={14} />
              </button>
            </div>

            <div className="modal-body">
              {scanningLocal ? (
                <div style={{ display: "flex", flexDirection: "column", gap: 10, padding: "12px 0" }}>
                  <div className="skeleton" style={{ height: 68 }} />
                  <div className="skeleton" style={{ height: 68 }} />
                </div>
              ) : foundSourceCount === 0 ? (
                <div className="muted" style={{ textAlign: "center", padding: "28px 12px" }}>
                  未发现可导入的本机配置
                </div>
              ) : (
                localSources
                  .filter((s) => s.found)
                  .map((src) => {
                    const activeItems = src.items.filter((it) => !it.skip_reason);
                    const skippedItems = src.items.filter((it) => Boolean(it.skip_reason));
                    const expandSkipped = Boolean(showSkippedBySource[src.id]);
                    const visibleItems = expandSkipped ? src.items : activeItems;
                    return (
                    <div key={src.id} style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                      <div
                        style={{
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 8,
                        }}
                      >
                        <div style={{ display: "flex", alignItems: "center", gap: 7 }}>
                          <span style={{ fontWeight: 600, fontSize: 12.5 }}>{src.name}</span>
                          {skippedItems.length > 0 && (
                            <button
                              className="btn ghost sm"
                              style={{ fontSize: 10.5, padding: "2px 6px" }}
                              onClick={() =>
                                setShowSkippedBySource((prev) => ({
                                  ...prev,
                                  [src.id]: !prev[src.id],
                                }))
                              }
                            >
                              {expandSkipped
                                ? `隐藏已跳过 · ${skippedItems.length}`
                                : `已跳过 · ${skippedItems.length}`}
                            </button>
                          )}
                        </div>
                        <span className="muted mono truncate" style={{ fontSize: 10.5, maxWidth: "52%" }}>
                          {src.path}
                        </span>
                      </div>

                      {src.error && (
                        <div className="tag coral" style={{ alignSelf: "flex-start" }}>
                          {src.error}
                        </div>
                      )}

                      <div className="inset-group">
                        {visibleItems.length === 0 ? (
                          <div className="list-row muted" style={{ fontSize: 12 }}>
                            无可导入项
                          </div>
                        ) : (
                          visibleItems.map((it) => {
                            const pickKey = `${src.id}::${it.ref_id}`;
                            const checked = Boolean(selectedPicks[pickKey]);
                            const mode = selectedPicks[pickKey] ?? "add";
                            const disabled = Boolean(it.skip_reason) || it.status === "same";

                            return (
                              <div
                                key={pickKey}
                                className="list-row"
                                style={{
                                  opacity: disabled ? 0.56 : 1,
                                  alignItems: "flex-start",
                                  padding: "9px 12px",
                                  gap: 10,
                                }}
                              >
                                <input
                                  type="checkbox"
                                  disabled={disabled}
                                  checked={checked}
                                  style={{ marginTop: 3, accentColor: "var(--accent)", cursor: disabled ? "not-allowed" : "pointer" }}
                                  onChange={(e) => {
                                    setSelectedPicks((prev) => {
                                      const next = { ...prev };
                                      if (e.target.checked) next[pickKey] = "add";
                                      else delete next[pickKey];
                                      return next;
                                    });
                                  }}
                                />

                                <div style={{ flex: 1, minWidth: 0 }}>
                                  <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                                    <strong style={{ fontSize: 12.5 }}>{it.name}</strong>
                                    <span className="tag muted mono" style={{ fontSize: 10 }}>
                                      {PROTOCOL_SHORT[it.protocol] ?? it.protocol}
                                    </span>
                                    {it.skip_reason ? (
                                      <span className="tag muted" style={{ fontSize: 10 }}>
                                        {it.skip_reason}
                                      </span>
                                    ) : it.status === "same" ? (
                                      <span className="tag emerald" style={{ fontSize: 10 }}>
                                        已存在
                                      </span>
                                    ) : it.status === "conflict" ? (
                                      <span className="tag amber" style={{ fontSize: 10 }}>
                                        同名冲突
                                      </span>
                                    ) : (
                                      <span className="tag accent" style={{ fontSize: 10 }}>
                                        可导入
                                      </span>
                                    )}
                                  </div>
                                  {it.base_url && (
                                    <div className="muted mono truncate" style={{ fontSize: 11, marginTop: 2 }}>
                                      {it.base_url} · {it.key_hint}
                                      {it.models.length > 0 ? ` · ${it.models.length} 模型` : ""}
                                    </div>
                                  )}
                                </div>

                                {checked && it.status === "conflict" && (
                                  <SegmentedControl
                                    value={mode}
                                    onChange={(m) =>
                                      setSelectedPicks((prev) => ({ ...prev, [pickKey]: m as "add" | "replace" }))
                                    }
                                    options={[
                                      { value: "add", label: "追加" },
                                      { value: "replace", label: "覆盖" },
                                    ]}
                                  />
                                )}
                              </div>
                            );
                          })
                        )}
                      </div>
                    </div>
                    );
                  })
              )}
            </div>

            <div className="modal-footer">
              <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                <button className="btn ghost sm" disabled={scanningLocal} onClick={openImportModal}>
                  <RefreshCw size={12} className={scanningLocal ? "spin" : ""} /> 重新扫描
                </button>
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                <button className="btn sm" onClick={() => setImportModalOpen(false)}>
                  取消
                </button>
                <button
                  className="btn primary sm"
                  disabled={selectedPickCount === 0 || importingLocal}
                  onClick={handleConfirmImport}
                >
                  <Download size={12} className={importingLocal ? "spin" : ""} />
                  <span>{importingLocal ? "导入中..." : `导入 ${selectedPickCount} 项`}</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
