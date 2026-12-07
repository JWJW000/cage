import { useEffect, useRef, type Dispatch, type MutableRefObject, type SetStateAction } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { IS_DEMO, IS_TAURI, isGlobalMemoryPath } from "../lib/demoDlp";
import type { ViewId } from "../lib/viewRegistry";
import type {
  AttentionEvent,
  CacheWasteReport,
  CageMcpStatusOverview,
  DoctorReport,
  GuardEvent,
  InstalledApp,
  LiveSessionsReport,
  LlmPresetDef,
  LoopAlert,
  McpGatewayStatus,
  MemoryGitHookStatus,
  PendingApprovalRequest,
  StatusSnapshot,
  ToolTraceReport,
} from "../types";
import type { GuardTab } from "../views/GuardCleanerView";
import type { McpSubTab } from "../views/McpSkillsView";
import type { MemorySubTab } from "../views/MemoryView";
import type { RuntimeTab } from "../views/RuntimeView";
import type { SettingsTab } from "../views/SettingsView";

export interface UseMainAppSubscriptionsDeps {
  view: ViewId;
  costWindow: string;
  selectedProjectPath: string;
  viewRef: MutableRefObject<ViewId>;
  traceHoursRef: MutableRefObject<number>;
  traceSeqRef: MutableRefObject<number>;
  gatewayRefreshSeqRef: MutableRefObject<number>;
  approvalEventEpochRef: MutableRefObject<number>;
  attentionEventEpochRef: MutableRefObject<number>;
  guardEventEpochRef: MutableRefObject<number>;
  loopAlertEpochRef: MutableRefObject<number>;
  notifyFilterRef: MutableRefObject<string | undefined>;
  doctorLoadedRef: MutableRefObject<boolean>;
  refresh: (silent?: boolean, forceMemory?: boolean) => Promise<void>;
  loadProjectMemory: (path: string) => Promise<void>;
  handleCheckUpdate: (silent?: boolean) => Promise<void>;
  showToast: (text: string, tone?: "ok" | "err" | "info", undoId?: string) => void;
  setView: Dispatch<SetStateAction<ViewId>>;
  setGuardTab: Dispatch<SetStateAction<GuardTab>>;
  setMcpSubTab: Dispatch<SetStateAction<McpSubTab>>;
  setRuntimeSubTab: Dispatch<SetStateAction<RuntimeTab>>;
  setSettingsTab: Dispatch<SetStateAction<SettingsTab>>;
  setMemoryRequestedSubTab: Dispatch<SetStateAction<MemorySubTab | null>>;
  setPaletteOpen: Dispatch<SetStateAction<boolean>>;
  setScrolled: Dispatch<SetStateAction<boolean>>;
  setLlmPresets: Dispatch<SetStateAction<LlmPresetDef[]>>;
  setAvailableTerminals: Dispatch<SetStateAction<InstalledApp[]>>;
  setAttentionEvents: Dispatch<SetStateAction<AttentionEvent[]>>;
  setStatus: Dispatch<SetStateAction<StatusSnapshot | null>>;
  setPendingApprovals: Dispatch<SetStateAction<PendingApprovalRequest[]>>;
  setLoopAlerts: Dispatch<SetStateAction<LoopAlert[]>>;
  setToolTrace: Dispatch<SetStateAction<ToolTraceReport | null>>;
  setGitHookStatus: Dispatch<SetStateAction<MemoryGitHookStatus | null>>;
  setLiveSessions: Dispatch<SetStateAction<LiveSessionsReport | null>>;
  setDoctorReport: Dispatch<SetStateAction<DoctorReport | null>>;
  setCacheWaste: Dispatch<SetStateAction<CacheWasteReport | null>>;
  setCageMcpStatus: Dispatch<SetStateAction<CageMcpStatusOverview | null>>;
  setMcpGateway: Dispatch<SetStateAction<McpGatewayStatus | null>>;
  setGatewayError: Dispatch<SetStateAction<string | null>>;
  setCageCliPath: Dispatch<SetStateAction<string | null>>;
}

export function useMainAppSubscriptions(deps: UseMainAppSubscriptionsDeps) {
  const {
    view,
    costWindow,
    selectedProjectPath,
    viewRef,
    traceHoursRef,
    traceSeqRef,
    gatewayRefreshSeqRef,
    approvalEventEpochRef,
    attentionEventEpochRef,
    guardEventEpochRef,
    loopAlertEpochRef,
    notifyFilterRef,
    doctorLoadedRef,
    refresh,
    loadProjectMemory,
    handleCheckUpdate,
    showToast,
    setView,
    setGuardTab,
    setMcpSubTab,
    setRuntimeSubTab,
    setSettingsTab,
    setMemoryRequestedSubTab,
    setPaletteOpen,
    setScrolled,
    setLlmPresets,
    setAvailableTerminals,
    setAttentionEvents,
    setStatus,
    setPendingApprovals,
    setLoopAlerts,
    setToolTrace,
    setGitHookStatus,
    setLiveSessions,
    setDoctorReport,
    setCacheWaste,
    setCageMcpStatus,
    setMcpGateway,
    setGatewayError,
    setCageCliPath,
  } = deps;

  const attentionSeqRef = useRef(0);

  useEffect(() => {
    if (!IS_TAURI) return;
    invoke<LlmPresetDef[]>("get_llm_presets")
      .then((list) => setLlmPresets(list))
      .catch(() => {});
    invoke<InstalledApp[]>("get_available_terminals_cmd")
      .then((list) => setAvailableTerminals(list))
      .catch(() => {});
  }, [setAvailableTerminals, setLlmPresets]);

  useEffect(() => {
    if (IS_DEMO) return;
    refresh(false, false);
    const id = window.setInterval(() => {
      if (!document.hidden) {
        refresh(true, false);
      }
    }, 20_000);
    const onVisible = () => {
      if (!document.hidden) {
        refresh(true, false);
      }
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [refresh]);

  useEffect(() => {
    if (IS_DEMO || !IS_TAURI) return;
    let unsubs: Array<() => void> = [];
    let cancelled = false;
    Promise.allSettled([
      listen<AttentionEvent>("cage://attention", (ev) => {
        attentionEventEpochRef.current += 1;
        setAttentionEvents((prev) =>
          prev.some((x) => x.id === ev.payload.id) ? prev : [ev.payload, ...prev].slice(0, 20)
        );
        const nf = notifyFilterRef.current;
        const isUrgent = ev.payload.event_type === "approval_wait";
        if (nf !== "off" && (nf !== "approvals" || isUrgent)) {
          showToast(`${ev.payload.agent} · ${ev.payload.message}`, "info");
        }
      }),
      listen<number>("cage://attention-changed", () => {
        attentionEventEpochRef.current += 1;
        const seq = ++attentionSeqRef.current;
        invoke<AttentionEvent[]>("get_attention_events", { limit: 20 })
          .then((events) => {
            if (!cancelled && attentionSeqRef.current === seq) {
              setAttentionEvents(events);
            }
          })
          .catch(() => {});
      }),
      listen<GuardEvent>("cage://guard-event", (ev) => {
        guardEventEpochRef.current += 1;
        setStatus((prev) =>
          prev
            ? {
                ...prev,
                guard_events: [ev.payload, ...prev.guard_events].slice(0, 50),
              }
            : prev
        );
      }),
      listen<PendingApprovalRequest>("cage://approval-request", (ev) => {
        approvalEventEpochRef.current += 1;
        setPendingApprovals((prev) =>
          prev.some((x) => x.request_id === ev.payload.request_id)
            ? prev
            : [ev.payload, ...prev]
        );
        if (notifyFilterRef.current !== "off") {
          showToast(`${ev.payload.agent} 请求审批 · ${ev.payload.tool_name}`, "info");
        }
      }),
      listen<{ request_id: string }>("cage://approval-resolved", (ev) => {
        approvalEventEpochRef.current += 1;
        setPendingApprovals((prev) =>
          prev.filter((x) => x.request_id !== ev.payload.request_id)
        );
      }),
      listen<LoopAlert>("cage://loop-alert", (ev) => {
        loopAlertEpochRef.current += 1;
        setLoopAlerts((prev) => {
          const key = `${ev.payload.kind}:${ev.payload.server}:${ev.payload.tool}`;
          return [ev.payload, ...prev.filter((x) => `${x.kind}:${x.server}:${x.tool}` !== key)].slice(
            0,
            10
          );
        });
        if (notifyFilterRef.current !== "off") {
          showToast(
            `死循环告警 · ${ev.payload.server}/${ev.payload.tool} 连续 ${ev.payload.repeat_count} 次`,
            "err"
          );
        }
      }),
      listen<number>("cage://trace-updated", (ev) => {
        if (ev.payload === 0) {
          loopAlertEpochRef.current += 1;
          setLoopAlerts([]);
        }
        if (viewRef.current === "guard") {
          const seq = ++traceSeqRef.current;
          invoke<ToolTraceReport>("get_tool_trace_cmd", {
            hours: traceHoursRef.current,
            limit: 40,
          })
            .then((rep) => {
              if (!cancelled && traceSeqRef.current === seq) {
                setToolTrace(rep);
                setLoopAlerts(rep.loop_alerts ?? []);
              }
            })
            .catch(() => {});
        }
      }),
    ]).then((results) => {
      const fns = results
        .filter((r): r is PromiseFulfilledResult<() => void> => r.status === "fulfilled")
        .map((r) => r.value);
      if (cancelled) {
        fns.forEach((u) => u());
      } else {
        unsubs = fns;
      }
    });
    return () => {
      cancelled = true;
      unsubs.forEach((u) => u());
    };
  }, [
    approvalEventEpochRef,
    attentionEventEpochRef,
    guardEventEpochRef,
    loopAlertEpochRef,
    notifyFilterRef,
    setAttentionEvents,
    setLoopAlerts,
    setPendingApprovals,
    setStatus,
    setToolTrace,
    showToast,
    traceHoursRef,
    traceSeqRef,
    viewRef,
  ]);

  useEffect(() => {
    if (IS_DEMO || !IS_TAURI) return;
    const t = window.setTimeout(() => {
      handleCheckUpdate(true);
    }, 4000);
    return () => window.clearTimeout(t);
  }, [handleCheckUpdate]);

  useEffect(() => {
    let cancelled = false;
    if (view === "memory" && selectedProjectPath) {
      loadProjectMemory(selectedProjectPath);
      if (!IS_DEMO && IS_TAURI && !isGlobalMemoryPath(selectedProjectPath)) {
        setGitHookStatus((prev) => (prev && prev.project_path === selectedProjectPath ? prev : null));
        invoke<MemoryGitHookStatus>("get_memory_git_hook_status", {
          projectPath: selectedProjectPath,
        })
          .then((st) => {
            if (!cancelled) setGitHookStatus(st);
          })
          .catch(() => {
            if (!cancelled) setGitHookStatus(null);
          });
      } else if (isGlobalMemoryPath(selectedProjectPath)) {
        setGitHookStatus(null);
      }
    }
    return () => {
      cancelled = true;
    };
  }, [view, selectedProjectPath, loadProjectMemory, setGitHookStatus]);

  useEffect(() => {
    if (IS_DEMO || !IS_TAURI) return;
    let cancelled = false;
    let pollSeq = 0;
    const pollSessions = () => {
      if (!document.hidden) {
        const seq = ++pollSeq;
        invoke<LiveSessionsReport>("get_live_sessions", { maxAgeMins: 90 })
          .then((rep) => {
            if (!cancelled && pollSeq === seq) {
              setLiveSessions(rep);
            }
          })
          .catch(() => {});
      }
    };
    const timer = window.setInterval(pollSessions, 10_000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [setLiveSessions]);

  useEffect(() => {
    if (IS_DEMO || !IS_TAURI) return;
    let cancelled = false;
    if (view === "overview" && !doctorLoadedRef.current) {
      invoke<DoctorReport>("run_doctor_cmd", { fix: false })
        .then((rep) => {
          if (cancelled) return;
          doctorLoadedRef.current = true;
          setDoctorReport(rep);
        })
        .catch(() => {});
    }
    if (view === "guard") {
      const traceSeq = ++traceSeqRef.current;
      invoke<ToolTraceReport>("get_tool_trace_cmd", {
        hours: traceHoursRef.current,
        limit: 40,
      })
        .then((rep) => {
          if (cancelled || traceSeqRef.current !== traceSeq) return;
          setToolTrace(rep);
          setLoopAlerts(rep.loop_alerts ?? []);
        })
        .catch(() => {});
    }
    if (view === "billing") {
      const days = costWindow === "7" ? 7 : costWindow === "all" ? 365 : 30;
      invoke<CacheWasteReport>("get_cache_waste_report", { days })
        .then((rep) => {
          if (!cancelled) setCacheWaste(rep);
        })
        .catch(() => {});
    }
    if (view === "mcp" || view === "memory") {
      invoke<CageMcpStatusOverview>("get_cage_mcp_status")
        .then((st) => {
          if (!cancelled) setCageMcpStatus(st);
        })
        .catch(() => {});
    }
    if (view === "mcp") {
      const seq = ++gatewayRefreshSeqRef.current;
      invoke<McpGatewayStatus>("get_mcp_gateway_status_cmd", { sourceFilter: null })
        .then((gw) => {
          if (cancelled || gatewayRefreshSeqRef.current !== seq) return;
          setMcpGateway(gw);
          setGatewayError(null);
        })
        .catch((e) => {
          if (!cancelled && gatewayRefreshSeqRef.current === seq) setGatewayError(String(e));
        });
    }
    if (view === "settings") {
      invoke<string | null>("get_cage_cli_path")
        .then((p) => {
          if (!cancelled) setCageCliPath(p);
        })
        .catch(() => {});
    }
    return () => {
      cancelled = true;
    };
  }, [
    view,
    costWindow,
    doctorLoadedRef,
    traceHoursRef,
    traceSeqRef,
    gatewayRefreshSeqRef,
    setDoctorReport,
    setToolTrace,
    setLoopAlerts,
    setCacheWaste,
    setCageMcpStatus,
    setMcpGateway,
    setGatewayError,
    setCageCliPath,
  ]);

  useEffect(() => {
    if (IS_DEMO || !IS_TAURI) return;
    let unsub: (() => void) | null = null;
    let cancelled = false;
    listen<string>("cage://navigate", (ev) => {
      const raw = String(ev.payload || "").trim();
      const [base, sub] = raw.split(":");
      const target = base as ViewId;
      if (["overview", "memory", "runtime", "billing", "mcp", "guard", "settings"].includes(target)) {
        if (target === "guard" && sub && ["guard", "trace", "audit", "cleaner"].includes(sub)) {
          setGuardTab(sub as GuardTab);
        } else if (target === "mcp" && sub && ["agents", "mcp", "gateway", "skills"].includes(sub)) {
          setMcpSubTab(sub as McpSubTab);
        } else if (
          target === "runtime" &&
          sub &&
          ["all", "ports", "docker", "ai", "worktrees", "checkpoints", "sessions"].includes(sub)
        ) {
          setRuntimeSubTab(sub as RuntimeTab);
        } else if (target === "settings" && sub && ["general", "billing", "llm"].includes(sub)) {
          setSettingsTab(sub as SettingsTab);
        } else if (
          target === "memory" &&
          sub &&
          ["qa", "board", "drift", "graph", "sources"].includes(sub)
        ) {
          setMemoryRequestedSubTab(sub as MemorySubTab);
        }
        setView(target);
      }
    })
      .then((fn) => {
        if (cancelled) {
          fn();
        } else {
          unsub = fn;
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
      unsub?.();
    };
  }, [
    setGuardTab,
    setMcpSubTab,
    setMemoryRequestedSubTab,
    setRuntimeSubTab,
    setSettingsTab,
    setView,
  ]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (!(e.metaKey || e.ctrlKey) || e.altKey || e.shiftKey) return;
      const key = e.key.toLowerCase();
      if (key === "k") {
        if (e.ctrlKey && !e.metaKey) {
          const target = e.target as HTMLElement | null;
          if (
            target &&
            (target.tagName === "INPUT" ||
              target.tagName === "TEXTAREA" ||
              target.isContentEditable)
          ) {
            return;
          }
        }
        e.preventDefault();
        setPaletteOpen((v) => !v);
      } else if (key === "r") {
        e.preventDefault();
        refresh(false);
      } else if (key === "1") {
        e.preventDefault();
        setView("overview");
      } else if (key === "2") {
        e.preventDefault();
        setView("memory");
      } else if (key === "3") {
        e.preventDefault();
        setView("runtime");
      } else if (key === "4") {
        e.preventDefault();
        setView("billing");
      } else if (key === "5") {
        e.preventDefault();
        setView("mcp");
      } else if (key === "6") {
        e.preventDefault();
        setView("guard");
      } else if (key === ",") {
        e.preventDefault();
        setView("settings");
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [refresh, setPaletteOpen, setView]);

  useEffect(() => {
    setScrolled(false);
  }, [view, setScrolled]);
}
