import type { LlmModelItem, LlmModelRef, LlmProviderConfig } from "../../types";

export const PROTOCOL_OPTIONS = [
  { value: "openai_chat", label: "OpenAI Chat" },
  { value: "openai_responses", label: "OpenAI Responses" },
  { value: "anthropic", label: "Anthropic Messages" },
  { value: "gemini", label: "Google Gemini" },
];

export const PROTOCOL_SHORT: Record<string, string> = {
  openai_chat: "OpenAI",
  openai_responses: "Resp",
  anthropic: "Claude",
  gemini: "Gemini",
};

export const SOURCE_LABELS: Record<string, string> = {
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

export const TAG_META: Record<string, { label: string; tone: string }> = {
  reasoning: { label: "推理", tone: "indigo" },
  fast: { label: "快速", tone: "emerald" },
  vision: { label: "视觉", tone: "accent" },
  local: { label: "本地", tone: "muted" },
  free: { label: "免费", tone: "amber" },
};

export const PRESET_GROUPS: { id: string; title: string }[] = [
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

export function previewChatEndpoint(p: LlmProviderConfig, modelId: string): string {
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

export function inferModelItem(id: string): LlmModelItem {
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

export function encodeRef(r: LlmModelRef | null): string {
  return r && r.provider_id && r.model_id ? `${r.provider_id}::${r.model_id}` : "";
}

export function decodeRef(raw: string): LlmModelRef | null {
  if (!raw) return null;
  const idx = raw.indexOf("::");
  if (idx <= 0) return null;
  return { provider_id: raw.slice(0, idx), model_id: raw.slice(idx + 2) };
}
