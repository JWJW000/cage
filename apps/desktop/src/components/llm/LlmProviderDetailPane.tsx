import { useRef, useState } from "react";
import {
  Check,
  ChevronDown,
  ChevronRight,
  ExternalLink,
  Eye,
  EyeOff,
  Plus,
  RefreshCw,
  Trash2,
  X,
  Zap,
} from "lucide-react";
import { MacPopUpButton } from "../ui/MacPopUpButton";
import { MacToggle } from "../ui/MacToggle";
import { SegmentedControl } from "../ui/SegmentedControl";
import type {
  LlmHubConfig,
  LlmModelItem,
  LlmProviderConfig,
  LlmTestResult,
} from "../../types";
import { PROTOCOL_OPTIONS, TAG_META, previewChatEndpoint } from "./llmMeta";

interface Props {
  hub: LlmHubConfig;
  activeProvider: LlmProviderConfig;
  activeTest: LlmTestResult | undefined;
  filteredModels: LlmModelItem[];
  previewModel: string;
  showKey: boolean;
  setShowKey: (next: boolean | ((v: boolean) => boolean)) => void;
  showAdvanced: boolean;
  setShowAdvanced: (next: boolean | ((v: boolean) => boolean)) => void;
  confirmDeleteId: string | null;
  setConfirmDeleteId: (id: string | null) => void;
  newModelInput: string;
  setNewModelInput: (val: string) => void;
  modelQuery: string;
  setModelQuery: (val: string) => void;
  fetchingModels: boolean;
  testingTarget: string | null;
  mutateHub: (
    updater: (cur: LlmHubConfig) => LlmHubConfig,
    options?: { immediate?: boolean }
  ) => Promise<boolean> | void;
  updateProvider: (
    id: string,
    patch: Partial<LlmProviderConfig>,
    options?: { immediate?: boolean }
  ) => Promise<boolean> | void;
  onToggleModelEnabled: (providerId: string, modelId: string, enabled: boolean) => void;
  onRemoveModel: (providerId: string, modelId: string) => void;
  onTestClick: (modelId?: string, providerOverride?: LlmProviderConfig) => void;
  onDismissTestResult: (providerId: string) => void;
  onFetchClick: (providerOverride?: LlmProviderConfig) => void;
  onAddManualModel: () => void;
  onDeleteProvider: (id: string) => void;
  onOpenExternalUrl: (url: string) => void;
}

interface HeaderDraftRow {
  key: string;
  origKey: string;
  value: string;
  savedHint: string;
  dirty: boolean;
}

function buildHeaderDraftRows(headers: LlmProviderConfig["custom_headers"]): HeaderDraftRow[] {
  return headers.map((h) => ({
    key: h.key,
    origKey: h.key,
    value: "",
    savedHint: h.value,
    dirty: false,
  }));
}

function maskSecretHint(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  if (trimmed.includes("••••") || /^\$[A-Za-z_][A-Za-z0-9_]*$/.test(trimmed)) {
    return trimmed;
  }
  if (trimmed.length <= 12) return "••••";
  const prefixLen = trimmed.length >= 22 ? 6 : trimmed.length >= 16 ? 4 : 3;
  return `${trimmed.slice(0, prefixLen)}••••${trimmed.slice(-4)}`;
}

function originOfUrl(raw: string): string {
  const s = raw.trim().replace(/#$/, "");
  if (!s) return "";
  try {
    const u = new URL(s);
    const port = u.port || (u.protocol === "https:" ? "443" : u.protocol === "http:" ? "80" : "");
    return `${u.protocol}//${u.hostname.toLowerCase()}:${port}`;
  } catch {
    return s;
  }
}

function validateBaseUrlDraft(raw: string): string | null {
  const trimmed = raw.trim().replace(/#$/, "");
  if (!trimmed) return null;
  if (/[\r\n\0]/.test(trimmed)) return "API 地址包含非法换行或控制字符";
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "API 地址仅支持 http:// 或 https://";
    }
    if (!parsed.hostname) return "请输入有效的 API 地址";
    return null;
  } catch {
    return "请输入有效的 http:// 或 https:// 地址";
  }
}

export function LlmProviderDetailPane({
  hub,
  activeProvider,
  activeTest,
  filteredModels,
  previewModel,
  showKey,
  setShowKey,
  showAdvanced,
  setShowAdvanced,
  confirmDeleteId,
  setConfirmDeleteId,
  newModelInput,
  setNewModelInput,
  modelQuery,
  setModelQuery,
  fetchingModels,
  testingTarget,
  mutateHub,
  updateProvider,
  onToggleModelEnabled,
  onRemoveModel,
  onTestClick,
  onDismissTestResult,
  onFetchClick,
  onAddManualModel,
  onDeleteProvider,
  onOpenExternalUrl,
}: Props) {
  const [baseUrlDraftOverride, setBaseUrlDraftOverride] = useState<string | null>(null);
  const [apiKeyDraft, setApiKeyDraft] = useState("");
  const [apiKeyDirty, setApiKeyDirty] = useState(false);
  const [clearSavedKey, setClearSavedKey] = useState(false);
  const [headersDraftOverride, setHeadersDraftOverride] = useState<HeaderDraftRow[] | null>(null);
  const [tempDraftOverride, setTempDraftOverride] = useState<string | null>(null);
  const [maxTokensDraftOverride, setMaxTokensDraftOverride] = useState<string | null>(null);
  const [savingConnection, setSavingConnection] = useState(false);
  const [connectionError, setConnectionError] = useState<string | null>(null);
  const draftVersionRef = useRef(0);

  const commitTemperature = () => {
    if (tempDraftOverride === null) return;
    const v = parseFloat(tempDraftOverride);
    setTempDraftOverride(null);
    if (!Number.isNaN(v)) {
      const clamped = Math.round(Math.max(0, Math.min(2, v)) * 100) / 100;
      if (clamped !== hub.temperature) {
        mutateHub((cur) => ({ ...cur, temperature: clamped }));
      }
    }
  };

  const commitMaxTokens = () => {
    if (maxTokensDraftOverride === null) return;
    const v = parseInt(maxTokensDraftOverride, 10);
    setMaxTokensDraftOverride(null);
    if (!Number.isNaN(v)) {
      const clamped = Math.max(256, Math.min(32768, v));
      if (clamped !== hub.max_tokens) {
        mutateHub((cur) => ({ ...cur, max_tokens: clamped }));
      }
    }
  };

  const baseUrlDraft = baseUrlDraftOverride ?? activeProvider.base_url;
  const baseUrlDirty = baseUrlDraftOverride !== null && baseUrlDraftOverride !== activeProvider.base_url;
  const headersDraft = headersDraftOverride ?? buildHeaderDraftRows(activeProvider.custom_headers);
  const headersDirty = headersDraftOverride !== null;

  const mutateHeadersDraft = (fn: (rows: HeaderDraftRow[]) => HeaderDraftRow[]) => {
    draftVersionRef.current += 1;
    setConnectionError(null);
    setHeadersDraftOverride((prev) => fn(prev ?? buildHeaderDraftRows(activeProvider.custom_headers)));
  };

  const savedKeyHint = activeProvider.api_key.trim();
  const hasSavedKey = savedKeyHint.length > 0 && !clearSavedKey;
  const originChanged =
    baseUrlDirty && originOfUrl(baseUrlDraft) !== originOfUrl(activeProvider.base_url);
  const hasUneditedSavedHeaders = headersDraft.some(
    (h) =>
      Boolean(h.savedHint) &&
      !h.dirty &&
      h.key.toLowerCase() === h.origKey.toLowerCase()
  );
  const needsKeyForOriginChange =
    originChanged && hasSavedKey && apiKeyDraft.trim().length === 0;
  const needsHeadersForOriginChange = originChanged && hasUneditedSavedHeaders;
  const originChangeBlocked = needsKeyForOriginChange || needsHeadersForOriginChange;
  const hasConnectionDraft = baseUrlDirty || apiKeyDirty || clearSavedKey || headersDirty;

  const buildDraftPatch = (): Partial<LlmProviderConfig> => {
    const nextApiKey = clearSavedKey
      ? ""
      : apiKeyDirty
        ? apiKeyDraft
        : activeProvider.api_key;
    const nextHeaders = headersDirty
      ? headersDraft.map((h) => ({
          key: h.key,
          value:
            h.dirty || !h.savedHint || h.key.toLowerCase() !== h.origKey.toLowerCase()
              ? h.value
              : h.savedHint,
        }))
      : activeProvider.custom_headers;
    return {
      base_url: baseUrlDraft,
      api_key: nextApiKey,
      custom_headers: nextHeaders,
    };
  };

  const effectiveProvider: LlmProviderConfig = {
    ...activeProvider,
    ...buildDraftPatch(),
  };

  const commitConnectionDraft = async () => {
    if (!hasConnectionDraft || originChangeBlocked || savingConnection) return;
    const urlErr = validateBaseUrlDraft(baseUrlDraft);
    if (urlErr) {
      setConnectionError(urlErr);
      return;
    }
    setConnectionError(null);
    const versionAtSubmit = draftVersionRef.current;
    setSavingConnection(true);
    try {
      const ok = await Promise.resolve(
        updateProvider(activeProvider.id, buildDraftPatch(), { immediate: true })
      );
      if (ok !== false && draftVersionRef.current === versionAtSubmit) {
        setBaseUrlDraftOverride(null);
        setApiKeyDraft("");
        setApiKeyDirty(false);
        setClearSavedKey(false);
        setHeadersDraftOverride(null);
      }
    } finally {
      setSavingConnection(false);
    }
  };

  const resetConnectionDraft = () => {
    draftVersionRef.current += 1;
    setConnectionError(null);
    setBaseUrlDraftOverride(null);
    setApiKeyDraft("");
    setApiKeyDirty(false);
    setClearSavedKey(false);
    setHeadersDraftOverride(null);
  };

  return (
    <div className="llm-detail-pane">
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
              disabled={testingTarget !== null || originChangeBlocked}
              onClick={() => onTestClick(undefined, effectiveProvider)}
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
                  onClick={() => onDeleteProvider(activeProvider.id)}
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
                type="button"
                className="icon-btn"
                aria-label="关闭连通测试结果"
                onClick={() => onDismissTestResult(activeProvider.id)}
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

        <div
          className="list-row"
          style={{ flexDirection: "column", alignItems: "stretch", gap: 7, padding: "11px 14px" }}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
            <div style={{ fontWeight: 500 }}>API 地址</div>
            {hasConnectionDraft && (
              <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                <button className="btn sm ghost" onClick={resetConnectionDraft}>
                  重置
                </button>
                <button
                  className="btn sm primary"
                  disabled={originChangeBlocked || savingConnection}
                  onClick={() => void commitConnectionDraft()}
                >
                  {savingConnection ? "保存中…" : "保存变更"}
                </button>
              </div>
            )}
          </div>
          <input
            className="mac-input mono"
            style={{ width: "100%" }}
            placeholder="https://api.deepseek.com/v1"
            title="末尾加 # 可强制原样请求，不自动追加路径"
            value={baseUrlDraft}
            onChange={(e) => {
              const val = e.target.value;
              draftVersionRef.current += 1;
              setConnectionError(null);
              setBaseUrlDraftOverride(val === activeProvider.base_url ? null : val);
            }}
            onKeyDown={(e) => {
              if (e.nativeEvent.isComposing || e.keyCode === 229) return;
              if (e.key === "Enter") void commitConnectionDraft();
            }}
          />
          {connectionError && (
            <div style={{ fontSize: 11.5, color: "var(--coral)" }}>{connectionError}</div>
          )}
          <div className="llm-endpoint-preview">
            POST {previewChatEndpoint(effectiveProvider, previewModel)}
          </div>
        </div>

        <div
          className="list-row"
          style={{ flexDirection: "column", alignItems: "stretch", gap: 7, padding: "11px 14px" }}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
            <div style={{ fontWeight: 500 }}>API Key</div>
            {hasSavedKey && (
              <button
                className="btn sm ghost"
                onClick={() => {
                  draftVersionRef.current += 1;
                  setConnectionError(null);
                  setClearSavedKey(true);
                  setApiKeyDraft("");
                  setApiKeyDirty(false);
                }}
              >
                清除密钥
              </button>
            )}
          </div>
          <div style={{ display: "flex", gap: 6 }}>
            <input
              className="mac-input mono"
              style={{ flex: 1, minWidth: 0 }}
              type={showKey ? "text" : "password"}
              placeholder={
                needsKeyForOriginChange
                  ? "地址已变更，请输入新 API Key"
                  : hasSavedKey
                    ? `已保存 · ${maskSecretHint(savedKeyHint)}`
                    : activeProvider.preset === "ollama" || activeProvider.preset === "lmstudio"
                      ? "本地服务可留空"
                      : "sk-... 或 $API_KEY"
              }
              value={apiKeyDraft}
              onChange={(e) => {
                const val = e.target.value;
                draftVersionRef.current += 1;
                setConnectionError(null);
                setApiKeyDraft(val);
                setApiKeyDirty(val.trim().length > 0);
                setClearSavedKey(false);
              }}
              onKeyDown={(e) => {
                if (e.nativeEvent.isComposing || e.keyCode === 229) return;
                if (e.key === "Enter") commitConnectionDraft();
              }}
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
            disabled={fetchingModels || originChangeBlocked}
            onClick={() => onFetchClick(effectiveProvider)}
          >
            <RefreshCw size={11} className={fetchingModels ? "spin" : ""} />
            <span>{fetchingModels ? "同步中..." : "同步模型"}</span>
          </button>
        </div>

        <div className="inset-group">
          <div className="list-row" style={{ gap: 8, flexWrap: "wrap" }}>
            <input
              className="mac-input mono"
              style={{ flex: "1 1 180px", minWidth: 0 }}
              placeholder="添加模型 ID，逗号分隔"
              value={newModelInput}
              onChange={(e) => setNewModelInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.nativeEvent.isComposing || e.keyCode === 229) return;
                if (e.key === "Enter") onAddManualModel();
              }}
            />
            <button
              className="btn sm"
              disabled={!newModelInput.trim()}
              onClick={onAddManualModel}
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
                        disabled={testingTarget !== null || originChangeBlocked}
                        onClick={() => onTestClick(m.id, effectiveProvider)}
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
                            mutateHub((cur) => ({
                              ...cur,
                              providers: cur.providers.map((p) =>
                                p.id === activeProvider.id
                                  ? {
                                      ...p,
                                      enabled: true,
                                      models: p.models.map((item) =>
                                        item.id === m.id ? { ...item, enabled: true } : item
                                      ),
                                    }
                                  : p
                              ),
                              default_model: {
                                provider_id: activeProvider.id,
                                model_id: m.id,
                              },
                            }))
                          }
                        >
                          设为默认
                        </button>
                      )}
                      <MacToggle
                        checked={m.enabled}
                        onChange={(v) => onToggleModelEnabled(activeProvider.id, m.id, v)}
                      />
                      <button
                        className="icon-btn"
                        title="移除模型"
                        onClick={() => onRemoveModel(activeProvider.id, m.id)}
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
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                <div style={{ fontWeight: 500 }}>自定义请求头</div>
                <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                  {headersDirty && (
                    <button
                      className="btn sm primary"
                      disabled={originChangeBlocked}
                      onClick={commitConnectionDraft}
                    >
                      保存请求头
                    </button>
                  )}
                  <button
                    className="btn sm"
                    onClick={() => {
                      mutateHeadersDraft((prev) => [
                        ...prev,
                        { key: "", origKey: "", value: "", savedHint: "", dirty: true },
                      ]);
                    }}
                  >
                    <Plus size={11} /> 添加
                  </button>
                </div>
              </div>
              {headersDraft.map((h, idx) => (
                <div key={idx} style={{ display: "flex", gap: 6 }}>
                  <input
                    className="mac-input mono"
                    style={{ flex: 1 }}
                    placeholder="Header"
                    value={h.key}
                    onChange={(e) => {
                      const val = e.target.value;
                      mutateHeadersDraft((prev) =>
                        prev.map((item, i) => (i === idx ? { ...item, key: val } : item))
                      );
                    }}
                  />
                  <input
                    className="mac-input mono"
                    style={{ flex: 1 }}
                    placeholder={
                      !h.dirty && h.savedHint && h.key.toLowerCase() === h.origKey.toLowerCase()
                        ? originChanged
                          ? "地址已变更，请重新输入请求头值"
                          : `已保存 · ${maskSecretHint(h.savedHint)}`
                        : "Value"
                    }
                    value={h.value}
                    onChange={(e) => {
                      const val = e.target.value;
                      mutateHeadersDraft((prev) =>
                        prev.map((item, i) =>
                          i === idx
                            ? {
                                ...item,
                                value: val,
                                dirty: !(item.savedHint && val.trim().length === 0),
                              }
                            : item
                        )
                      );
                    }}
                  />
                  <button
                    type="button"
                    className="icon-btn"
                    aria-label="删除请求头"
                    onClick={() => {
                      mutateHeadersDraft((prev) => prev.filter((_, i) => i !== idx));
                    }}
                  >
                    <X size={12} />
                  </button>
                </div>
              ))}
            </div>

            <div className="list-row" style={{ flexWrap: "wrap", gap: 10 }}>
              <div style={{ fontWeight: 500 }}>推理强度</div>
              <SegmentedControl
                value={hub.reasoning_effort}
                onChange={(v) => mutateHub((cur) => ({ ...cur, reasoning_effort: v }))}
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
                onChange={(v) => mutateHub((cur) => ({ ...cur, failover_policy: v }))}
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
                  value={tempDraftOverride ?? String(hub.temperature)}
                  onChange={(e) => setTempDraftOverride(e.target.value)}
                  onBlur={commitTemperature}
                  onKeyDown={(e) => {
                    if (e.nativeEvent.isComposing || e.keyCode === 229) return;
                    if (e.key === "Enter") {
                      e.currentTarget.blur();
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
                  value={maxTokensDraftOverride ?? String(hub.max_tokens)}
                  onChange={(e) => setMaxTokensDraftOverride(e.target.value)}
                  onBlur={commitMaxTokens}
                  onKeyDown={(e) => {
                    if (e.nativeEvent.isComposing || e.keyCode === 229) return;
                    if (e.key === "Enter") {
                      e.currentTarget.blur();
                    }
                  }}
                />
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
