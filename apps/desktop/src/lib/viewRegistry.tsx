import { type ComponentType, lazy } from "react";

export type ViewId = "overview" | "memory" | "runtime" | "billing" | "mcp" | "guard" | "settings";

export interface ToastMsg {
  text: string;
  tone: "ok" | "err" | "info";
  undoId?: string;
}

export const VIEW_TITLES: Record<ViewId, string> = {
  overview: "总览",
  memory: "项目记忆",
  runtime: "运行时",
  billing: "AI 账单",
  mcp: "Agent 与 MCP",
  guard: "护栏与清理",
  settings: "设置与授权",
};

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function createPrefetchableView<T extends ComponentType<any>>(
  loader: () => Promise<{ default: T }>
) {
  let resolved: T | null = null;
  let promise: Promise<{ default: T }> | null = null;
  const prefetch = () => {
    if (!promise) {
      promise = loader().then((mod) => {
        resolved = mod.default;
        return mod;
      });
    }
    return promise;
  };
  const LazyComp = lazy(prefetch);
  const Component = (props: React.ComponentProps<T>) => {
    if (resolved) {
      const SyncComp = resolved;
      return <SyncComp {...props} />;
    }
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    return <LazyComp {...(props as any)} />;
  };
  return { Component, prefetch };
}

const billingViewChunk = createPrefetchableView(() =>
  import("../views/BillingView").then((m) => ({ default: m.BillingView }))
);
const guardCleanerViewChunk = createPrefetchableView(() =>
  import("../views/GuardCleanerView").then((m) => ({ default: m.GuardCleanerView }))
);
const mcpSkillsViewChunk = createPrefetchableView(() =>
  import("../views/McpSkillsView").then((m) => ({ default: m.McpSkillsView }))
);
const memoryViewChunk = createPrefetchableView(() =>
  import("../views/MemoryView").then((m) => ({ default: m.MemoryView }))
);
const overviewViewChunk = createPrefetchableView(() =>
  import("../views/OverviewView").then((m) => ({ default: m.OverviewView }))
);
const runtimeViewChunk = createPrefetchableView(() =>
  import("../views/RuntimeView").then((m) => ({ default: m.RuntimeView }))
);
const settingsViewChunk = createPrefetchableView(() =>
  import("../views/SettingsView").then((m) => ({ default: m.SettingsView }))
);


export const BillingView = billingViewChunk.Component;
export const GuardCleanerView = guardCleanerViewChunk.Component;
export const McpSkillsView = mcpSkillsViewChunk.Component;
export const MemoryView = memoryViewChunk.Component;
export const OverviewView = overviewViewChunk.Component;
export const RuntimeView = runtimeViewChunk.Component;
export const SettingsView = settingsViewChunk.Component;

export function prefetchMainViews() {
  void Promise.all([
    overviewViewChunk.prefetch(),
    runtimeViewChunk.prefetch(),
    billingViewChunk.prefetch(),
    guardCleanerViewChunk.prefetch(),
    mcpSkillsViewChunk.prefetch(),
    settingsViewChunk.prefetch(),
    memoryViewChunk.prefetch(),
  ]).catch(() => {});
}
