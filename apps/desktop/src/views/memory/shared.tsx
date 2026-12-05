import type { MemoryFact, MemoryLineDiff } from "../../types";

export type MemorySubTab = "qa" | "board" | "drift" | "graph" | "sources";
export type StatusFilter = "all" | "drift" | "stale" | "pinned" | "llm" | "dismissed";
export type CatFilter = "all" | "constraint" | "architecture" | "decision" | "gotcha" | "command";

export interface ConflictPreviewState {
  conflictId: string;
  winnerFactId: string;
  loserFactId: string;
  winnerLabel: string;
  loserLabel: string;
  diff: MemoryLineDiff;
  customLine: string;
}

export interface DrawerPendingAction {
  factId: string;
  kind: "analyze" | "edit";
  seq: number;
}

export function repoTrustCategoryLabel(cat: string): string {
  switch (cat.toLowerCase()) {
    case "hook":
    case "hooks":
      return "钩子";
    case "secret":
    case "secrets":
      return "密钥";
    case "mcp":
      return "MCP";
    case "rules":
    case "rule":
    case "prompt":
      return "规则";
    case "git":
      return "Git";
    default:
      return cat;
  }
}

export const CAT_META: Record<string, { label: string; tone: "coral" | "accent" | "indigo" | "amber" | "muted" }> = {
  constraint: { label: "硬性红线", tone: "coral" },
  architecture: { label: "核心架构", tone: "accent" },
  decision: { label: "关键决策", tone: "indigo" },
  gotcha: { label: "踩坑约定", tone: "amber" },
  command: { label: "构建命令", tone: "muted" },
};


export const STATUS_META: Record<string, { label: string; tone: "emerald" | "amber" | "coral" | "muted" }> = {
  verified: { label: "已验证", tone: "emerald" },
  stale: { label: "疑似过期", tone: "amber" },
  hallucinated: { label: "疑似幻觉", tone: "coral" },
  conflict: { label: "文档冲突", tone: "coral" },
  unverified: { label: "待核验", tone: "muted" },
};


export const UNDO_KIND_LABEL: Record<string, { label: string; tone: "accent" | "coral" | "indigo" | "emerald" | "muted" }> = {
  replace: { label: "改写", tone: "accent" },
  delete: { label: "删除", tone: "coral" },
  conflict: { label: "冲突裁决", tone: "indigo" },
  batch: { label: "批量修复", tone: "emerald" },
  promote: { label: "写入文档", tone: "accent" },
  sync_rules: { label: "规则同步", tone: "indigo" },
};


export const VERDICT_META: Record<string, { label: string; tone: "emerald" | "amber" | "coral" | "muted" }> = {
  accurate: { label: "准确有效", tone: "emerald" },
  outdated: { label: "疑似过期", tone: "amber" },
  incorrect: { label: "存在错误", tone: "coral" },
  ambiguous: { label: "表述模糊", tone: "muted" },
};


export function looksEnglish(text: string): boolean {
  const cjk = (text.match(/[\u4e00-\u9fff]/g) ?? []).length;
  const latin = (text.match(/[A-Za-z]/g) ?? []).length;
  return latin >= 12 && cjk === 0;
}


export function renderRichAnswerText(text: string) {
  // Lightweight safe renderer for **bold** and `inline code` in grounded AI answers
  const tokens = text.split(/(\*\*[^*\n]+\*\*|`[^`\n]+`)/g);
  return tokens.map((tok, i) => {
    if (tok.startsWith("**") && tok.endsWith("**") && tok.length > 4) {
      return <strong key={i}>{tok.slice(2, -2)}</strong>;
    }
    if (tok.startsWith("`") && tok.endsWith("`") && tok.length > 2) {
      return (
        <code key={i} className="mem-inline-code">
          {tok.slice(1, -1)}
        </code>
      );
    }
    return tok;
  });
}


export function getFactOriginalLine(fact: MemoryFact): string {
  // Always prefer untruncated `raw_line` from backend to prevent >140-char truncation data loss (FM-9).
  if (fact.raw_line) return fact.raw_line;
  if (fact.suggested_fix?.original_line) return fact.suggested_fix.original_line;
  const matched = fact.context_lines?.find((c) => c.is_match)?.text;
  if (matched) return matched;
  return `- ${fact.detail}`;
}


export function fmtShortClock(iso?: string | null): string | null {
  if (!iso) return null;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return null;
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  return `${hh}:${mm}`;
}


export function replaceFirstToken(line: string, oldTok: string, newTok: string): string {
  if (!oldTok || oldTok === newTok) return line;
  const idx = line.indexOf(oldTok);
  if (idx < 0) return line;
  return `${line.slice(0, idx)}${newTok}${line.slice(idx + oldTok.length)}`;
}

