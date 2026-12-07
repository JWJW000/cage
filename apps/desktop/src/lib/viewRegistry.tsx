import { type ComponentType, createElement, lazy } from "react";

export type ViewId = "overview" | "memory" | "runtime" | "billing" | "mcp" | "guard" | "settings";

export interface ToastMsg {
  text: string;
  tone: "ok" | "err" | "info";
  undoId?: string;
  forceUndo?: boolean;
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

function createPrefetchableView<P extends object>(loader: () => Promise<ComponentType<P>>) {
  let resolved: ComponentType<P> | null = null;
  let promise: Promise<{ default: ComponentType<P> }> | null = null;
  const prefetch = () => {
    if (!promise) {
      promise = loader()
        .then((comp) => {
          resolved = comp;
          return { default: comp };
        })
        .catch((err) => {
          promise = null;
          throw err;
        });
    }
    return promise;
  };
  const LazyComp = lazy(prefetch);
  const Component = (props: P) => {
    if (resolved) {
      return createElement(resolved, props);
    }
    return createElement(LazyComp, props);
  };
  return { Component, prefetch };
}

const billingViewChunk = createPrefetchableView(() =>
  import("../views/BillingView").then((m) => m.BillingView)
);
const guardCleanerViewChunk = createPrefetchableView(() =>
  import("../views/GuardCleanerView").then((m) => m.GuardCleanerView)
);
const mcpSkillsViewChunk = createPrefetchableView(() =>
  import("../views/McpSkillsView").then((m) => m.McpSkillsView)
);
const memoryViewChunk = createPrefetchableView(() =>
  import("../views/MemoryView").then((m) => m.MemoryView)
);
const overviewViewChunk = createPrefetchableView(() =>
  import("../views/OverviewView").then((m) => m.OverviewView)
);
const runtimeViewChunk = createPrefetchableView(() =>
  import("../views/RuntimeView").then((m) => m.RuntimeView)
);
const settingsViewChunk = createPrefetchableView(() =>
  import("../views/SettingsView").then((m) => m.SettingsView)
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
