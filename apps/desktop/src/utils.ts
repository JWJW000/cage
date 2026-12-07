import type { CageConfig, InstalledApp, SandboxEnvPolicy, SandboxProfile } from "./types";

export function normalizeSandboxProfile(raw: string | null | undefined): SandboxProfile {
  switch ((raw ?? "").trim().toLowerCase()) {
    case "workspace":
    case "default":
      return "workspace";
    case "offline":
    case "no-net":
    case "nonet":
      return "offline";
    case "review":
    case "read-only":
    case "readonly":
      return "review";
    case "strict":
    default:
      return "strict";
  }
}

export function normalizeSandboxEnvPolicy(raw: string | null | undefined): SandboxEnvPolicy {
  return (raw ?? "").trim().toLowerCase() === "inherit" ? "inherit" : "scrub";
}

export function terminalDisplayLabel(app: InstalledApp): string {
  switch (app.id) {
    case "ghostty":
      return "Ghostty";
    case "iterm2":
      return "iTerm2";
    case "warp":
      return "Warp";
    case "wezterm":
      return "WezTerm";
    case "terminal":
      return "终端";
    default:
      return app.name;
  }
}

export function buildTerminalOptions(
  availableTerminals: InstalledApp[],
  installedApps?: InstalledApp[]
): { value: string; label: string }[] {
  const list =
    availableTerminals.length > 0
      ? availableTerminals
      : (installedApps ?? []).filter((a) => a.kind === "terminal");
  return [
    { value: "auto", label: "自动检测" },
    ...list.map((app) => ({ value: app.id, label: terminalDisplayLabel(app) })),
  ];
}

export function isAutoFixableAudit(id: string): boolean {
  return (
    id === "AUD-PERM-01" ||
    id === "AUD-SSH-01" ||
    id === "AUD-ENV-01" ||
    id === "AUD-KEY-01" ||
    id === "AUD-DOCKER-01"
  );
}

export function fmtBytes(bytes: number): string {
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(2)} GB`;
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  if (bytes >= 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${bytes} B`;
}

export function fmtTokens(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return String(n);
}

const pad2 = (n: number) => String(n).padStart(2, "0");

export function fmtLocalTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso.slice(11, 19);
  return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

export function fmtLocalDateTime(iso: string, includeSeconds = false): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    return iso.slice(0, includeSeconds ? 19 : 16).replace("T", " ");
  }
  const base = `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
  return includeSeconds ? `${base}:${pad2(d.getSeconds())}` : base;
}

export function fmtMoney(officialUsd: number, cfg?: CageConfig | null): string {
  const mult = cfg ? Math.max(0.01, cfg.group_multiplier) : 1.0;
  const isCny = cfg ? cfg.currency.toUpperCase() === "CNY" : true;
  const fx = cfg ? Math.max(0.01, cfg.fx_rate) : 7.25;
  const val = officialUsd * mult * (isCny ? fx : 1.0);
  const sym = isCny ? "¥" : "$";
  if (val === 0) return `${sym}0.00`;
  if (val >= 0.01) return `${sym}${val.toFixed(2)}`;
  return `${sym}${val.toFixed(4)}`;
}

export function sevLabel(sev: string): string {
  switch (sev.toLowerCase()) {
    case "critical":
      return "严重";
    case "high":
      return "高危";
    case "medium":
      return "中危";
    case "low":
      return "提示";
    default:
      return "信息";
  }
}

export function sevTone(sev: string): "coral" | "amber" | "accent" | "muted" {
  switch (sev.toLowerCase()) {
    case "critical":
    case "high":
      return "coral";
    case "medium":
      return "amber";
    case "low":
      return "accent";
    default:
      return "muted";
  }
}

export function decisionLabel(dec: string): string {
  switch (dec.toLowerCase()) {
    case "block":
      return "已拦截";
    case "warn":
      return "告警";
    case "allow":
      return "已放行";
    default:
      return dec;
  }
}

export function sessionDiagnosisLabel(code: string): { text: string; tone: "emerald" | "amber" | "coral" } {
  switch (code) {
    case "context_bloat":
      return { text: "上下文膨胀 · 建议 /clear", tone: "coral" };
    case "cache_thrash":
      return { text: "缓存频繁失效 · 建议固定模型", tone: "amber" };
    case "high_context":
      return { text: "上下文偏长 · 建议 /compact", tone: "amber" };
    default:
      return { text: "上下文健康", tone: "emerald" };
  }
}

export function cacheCategoryLabel(cat: string): { label: string; color: string } {
  switch (cat) {
    case "ai":
      return { label: "AI 工具缓存", color: "var(--indigo)" };
    case "ide":
      return { label: "IDE 编辑器缓存", color: "var(--accent)" };
    case "packages":
      return { label: "包管理缓存", color: "var(--teal)" };
    case "build":
      return { label: "构建产物", color: "var(--amber)" };
    default:
      return { label: "其他", color: "var(--ink-tertiary)" };
  }
}

export function canonicalAgentKey(raw: string): string {
  const s = raw.trim().toLowerCase();
  if (!s) return "";
  if (s === "claude" || s === "claude code" || s.startsWith("claude-code")) return "claude";
  if (s === "codex" || s === "codex cli" || s.startsWith("codex-cli")) return "codex";
  if (s === "gemini" || s === "gemini cli" || s.startsWith("gemini-cli")) return "gemini";
  if (s === "opencode" || s === "open code") return "opencode";
  if (s === "cursor" || s === "cursor composer") return "cursor";
  if (s === "windsurf") return "windsurf";
  if (s === "aider") return "aider";
  if (s === "cline") return "cline";
  if (s === "roo" || s === "roo code") return "roo";
  return s;
}

export function approvalDedupKey(agent: string, project: string): string {
  return `${canonicalAgentKey(agent)}::${project.trim().toLowerCase()}`;
}

export function canResumeSessionAgent(agentId: string): boolean {
  return agentId === "claude" || agentId === "codex" || agentId === "opencode";
}
