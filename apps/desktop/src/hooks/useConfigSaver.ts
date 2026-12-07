import { useCallback, useEffect, useRef, type Dispatch, type SetStateAction } from "react";
import { invoke } from "@tauri-apps/api/core";
import { IS_DEMO, IS_TAURI } from "../lib/demoDlp";
import type { ToastMsg } from "../lib/viewRegistry";
import type { CageConfig, LlmHubConfig, StatusSnapshot } from "../types";

export type RunSerializedConfigMutation = <T>(
  fn: () => Promise<T>,
  applyResult?: (res: T, isLatestConfig: boolean) => void,
  extractConfig?: (res: T) => CageConfig | null | undefined
) => Promise<T>;

export interface SaveConfigOptions {
  immediate?: boolean;
}

export interface UseConfigSaverDeps {
  currentConfig: CageConfig | null;
  setStatus: Dispatch<SetStateAction<StatusSnapshot | null>>;
  showToast: (text: string, tone?: ToastMsg["tone"], undoId?: string) => void;
}

function diffConfigPatch(base: CageConfig | null, next: CageConfig): Partial<CageConfig> | null {
  if (!base) return null;
  const patch: Record<string, unknown> = {};
  const keys = new Set([...Object.keys(base), ...Object.keys(next)]) as Set<keyof CageConfig>;
  for (const key of keys) {
    if (JSON.stringify(base[key]) !== JSON.stringify(next[key])) {
      patch[key] = next[key];
    }
  }
  return patch as Partial<CageConfig>;
}

function mergeLlmHubPatch(
  baseHub: LlmHubConfig,
  draftHub: LlmHubConfig,
  freshHub: LlmHubConfig
): LlmHubConfig {
  const pick = <K extends keyof Omit<LlmHubConfig, "providers">>(k: K): LlmHubConfig[K] =>
    JSON.stringify(baseHub[k]) !== JSON.stringify(draftHub[k]) ? draftHub[k] : freshHub[k];

  const baseById = new Map(baseHub.providers.map((p) => [p.id, p]));
  const draftById = new Map(draftHub.providers.map((p) => [p.id, p]));
  const nextProviders: LlmHubConfig["providers"] = [];
  const seen = new Set<string>();

  for (const fp of freshHub.providers) {
    const bp = baseById.get(fp.id);
    const dp = draftById.get(fp.id);
    if (bp && !dp) {
      continue;
    }
    if (dp && (!bp || JSON.stringify(bp) !== JSON.stringify(dp))) {
      nextProviders.push(dp);
    } else {
      nextProviders.push(fp);
    }
    seen.add(fp.id);
  }

  for (const dp of draftHub.providers) {
    if (!seen.has(dp.id) && !baseById.has(dp.id)) {
      nextProviders.push(dp);
      seen.add(dp.id);
    }
  }

  return {
    ...freshHub,
    default_model: pick("default_model"),
    audit_model: pick("audit_model"),
    fallback_model: pick("fallback_model"),
    temperature: pick("temperature"),
    max_tokens: pick("max_tokens"),
    failover_policy: pick("failover_policy"),
    reasoning_effort: pick("reasoning_effort"),
    providers: nextProviders,
  };
}

function rebaseConfigPatch(
  fresh: CageConfig,
  base: CageConfig | null,
  patch: Partial<CageConfig>
): CageConfig {
  const rebased: CageConfig = { ...fresh, ...patch };
  if (patch.llm_hub && base?.llm_hub && fresh.llm_hub) {
    rebased.llm_hub = mergeLlmHubPatch(base.llm_hub, patch.llm_hub, fresh.llm_hub);
  }
  return rebased;
}

export function useConfigSaver({ currentConfig, setStatus, showToast }: UseConfigSaverDeps) {
  const timerRef = useRef<number | null>(null);
  const writeSeqRef = useRef(0);
  const mutationEpochRef = useRef(0);
  const inFlightCountRef = useRef(0);
  const inFlightPromiseRef = useRef<Promise<void> | null>(null);
  const latestConfigRef = useRef<CageConfig | null>(currentConfig);
  const pendingDraftRef = useRef<{
    base: CageConfig | null;
    draft: CageConfig;
    patch: Partial<CageConfig> | null;
    mutationEpoch: number;
    resolvers: Array<(ok: boolean) => void>;
  } | null>(null);

  if (currentConfig && !pendingDraftRef.current && inFlightCountRef.current === 0) {
    latestConfigRef.current = currentConfig;
  }

  useEffect(() => {
    return () => {
      if (timerRef.current) window.clearTimeout(timerRef.current);
      if (pendingDraftRef.current) {
        for (const resolve of pendingDraftRef.current.resolvers) resolve(false);
        pendingDraftRef.current = null;
      }
    };
  }, []);

  const commitConfigSave = useCallback(
    (
      base: CageConfig | null,
      draft: CageConfig,
      patch: Partial<CageConfig> | null,
      draftMutationEpoch: number,
      seq: number,
      toastOnSuccess: boolean,
      resolvers: Array<(ok: boolean) => void> = []
    ): Promise<boolean> => {
      inFlightCountRef.current += 1;
      const prevFlight = inFlightPromiseRef.current;
      let ok = false;
      let savePromise: Promise<void> | null = null;
      const resultPromise = (async (): Promise<boolean> => {
        if (prevFlight) {
          await prevFlight.catch(() => {});
        }
        try {
          let payload = draft;
          if (patch && mutationEpochRef.current !== draftMutationEpoch) {
            try {
              const fresh = await invoke<CageConfig>("get_config");
              payload = rebaseConfigPatch(fresh, base, patch);
            } catch {
              payload = draft;
            }
          }
          const saved = await invoke<CageConfig>("update_config", { config: payload });
          latestConfigRef.current = saved;
          ok = true;
          if (writeSeqRef.current === seq) {
            setStatus((prev) => (prev ? { ...prev, config: saved } : prev));
            if (toastOnSuccess) showToast("配置已保存");
          }
        } catch (e) {
          ok = false;
          if (writeSeqRef.current === seq) {
            showToast(`保存配置失败：${String(e)}`, "err");
            try {
              const fresh = await invoke<CageConfig>("get_config");
              latestConfigRef.current = fresh;
              if (writeSeqRef.current === seq) {
                setStatus((prev) => (prev ? { ...prev, config: fresh } : prev));
              }
            } catch {
            }
          }
        } finally {
          inFlightCountRef.current = Math.max(0, inFlightCountRef.current - 1);
          if (savePromise && inFlightPromiseRef.current === savePromise) {
            inFlightPromiseRef.current = null;
          }
          for (const resolve of resolvers) resolve(ok);
        }
        return ok;
      })();
      savePromise = resultPromise.then(() => undefined);
      inFlightPromiseRef.current = savePromise;
      return resultPromise;
    },
    [setStatus, showToast]
  );

  const handleSaveConfig = useCallback(
    (next: CageConfig, options?: SaveConfigOptions): Promise<boolean> => {
      const seq = ++writeSeqRef.current;
      const existingPending = pendingDraftRef.current;
      const base = existingPending ? existingPending.base : latestConfigRef.current;
      const delta = diffConfigPatch(base, next);
      const mergedPatch = delta ?? existingPending?.patch ?? null;
      const draftEpoch = existingPending?.mutationEpoch ?? mutationEpochRef.current;
      const resolvers = existingPending ? [...existingPending.resolvers] : [];
      setStatus((prev) => (prev ? { ...prev, config: next } : prev));
      if (timerRef.current) {
        window.clearTimeout(timerRef.current);
        timerRef.current = null;
      }
      if (IS_DEMO) {
        return new Promise<boolean>((resolve) => {
          resolvers.push(resolve);
          if (options?.immediate) {
            pendingDraftRef.current = null;
            latestConfigRef.current = next;
            if (writeSeqRef.current === seq) {
              showToast("已更新偏好配置");
            }
            for (const r of resolvers) r(true);
            return;
          }
          pendingDraftRef.current = {
            base,
            draft: next,
            patch: mergedPatch,
            mutationEpoch: draftEpoch,
            resolvers,
          };
          timerRef.current = window.setTimeout(() => {
            timerRef.current = null;
            const item = pendingDraftRef.current;
            pendingDraftRef.current = null;
            latestConfigRef.current = item?.draft ?? next;
            if (writeSeqRef.current === seq) {
              showToast("已更新偏好配置");
            }
            for (const r of item?.resolvers ?? resolvers) r(true);
          }, 350);
        });
      }
      if (options?.immediate) {
        pendingDraftRef.current = null;
        return commitConfigSave(base, next, mergedPatch, draftEpoch, seq, true, resolvers);
      }
      return new Promise<boolean>((resolve) => {
        resolvers.push(resolve);
        pendingDraftRef.current = {
          base,
          draft: next,
          patch: mergedPatch,
          mutationEpoch: draftEpoch,
          resolvers,
        };
        timerRef.current = window.setTimeout(() => {
          timerRef.current = null;
          const item = pendingDraftRef.current;
          pendingDraftRef.current = null;
          void commitConfigSave(
            item?.base ?? base,
            item?.draft ?? next,
            item?.patch ?? mergedPatch,
            item?.mutationEpoch ?? draftEpoch,
            seq,
            true,
            item?.resolvers ?? resolvers
          );
        }, 350);
      });
    },
    [commitConfigSave, setStatus, showToast]
  );

  const flushPendingConfigSave = useCallback(async () => {
    let flushedAny = false;
    while (
      timerRef.current !== null ||
      inFlightPromiseRef.current !== null ||
      pendingDraftRef.current !== null
    ) {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
        timerRef.current = null;
      }
      if (inFlightPromiseRef.current !== null) {
        await inFlightPromiseRef.current;
        continue;
      }
      const pending = pendingDraftRef.current;
      pendingDraftRef.current = null;
      if (pending && !IS_DEMO && IS_TAURI) {
        const seq = ++writeSeqRef.current;
        flushedAny = true;
        await commitConfigSave(
          pending.base,
          pending.draft,
          pending.patch,
          pending.mutationEpoch,
          seq,
          false,
          pending.resolvers
        );
      } else if (pending) {
        latestConfigRef.current = pending.draft;
        for (const r of pending.resolvers) r(true);
      }
    }
    if (!flushedAny) {
      writeSeqRef.current += 1;
    }
  }, [commitConfigSave]);

  const runSerializedConfigMutation = useCallback(
    async <T,>(
      fn: () => Promise<T>,
      applyResult?: (res: T, isLatestConfig: boolean) => void,
      extractConfig?: (res: T) => CageConfig | null | undefined
    ): Promise<T> => {
      await flushPendingConfigSave();
      const prevFlight = inFlightPromiseRef.current;
      let release!: () => void;
      const gate = new Promise<void>((resolve) => {
        release = resolve;
      });
      inFlightCountRef.current += 1;
      inFlightPromiseRef.current = gate;
      try {
        if (prevFlight) {
          await prevFlight.catch(() => {});
        }
        const seq = ++writeSeqRef.current;
        const result = await fn();
        mutationEpochRef.current += 1;
        const nextCfg = extractConfig?.(result);
        if (nextCfg) {
          latestConfigRef.current = nextCfg;
        }
        applyResult?.(result, writeSeqRef.current === seq);
        return result;
      } finally {
        inFlightCountRef.current = Math.max(0, inFlightCountRef.current - 1);
        if (inFlightPromiseRef.current === gate) {
          inFlightPromiseRef.current = null;
        }
        release();
      }
    },
    [flushPendingConfigSave]
  );

  const snapshotConfigWriteSeq = useCallback(() => writeSeqRef.current, []);

  const hasPendingConfigSave = useCallback(
    (seqBefore: number) =>
      timerRef.current !== null ||
      inFlightCountRef.current > 0 ||
      writeSeqRef.current !== seqBefore,
    []
  );

  return {
    handleSaveConfig,
    runSerializedConfigMutation,
    snapshotConfigWriteSeq,
    hasPendingConfigSave,
  };
}
