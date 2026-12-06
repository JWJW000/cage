import { useCallback, useEffect, useRef, type Dispatch, type SetStateAction } from "react";
import { invoke } from "@tauri-apps/api/core";
import { IS_DEMO, IS_TAURI } from "../lib/demoDlp";
import type { ToastMsg } from "../lib/viewRegistry";
import type { CageConfig, StatusSnapshot } from "../types";

export type RunSerializedConfigMutation = <T>(
  fn: () => Promise<T>,
  applyResult?: (res: T, isLatestConfig: boolean) => void
) => Promise<T>;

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

export function useConfigSaver({ currentConfig, setStatus, showToast }: UseConfigSaverDeps) {
  const timerRef = useRef<number | null>(null);
  const writeSeqRef = useRef(0);
  const mutationEpochRef = useRef(0);
  const inFlightCountRef = useRef(0);
  const inFlightPromiseRef = useRef<Promise<void> | null>(null);
  const latestConfigRef = useRef<CageConfig | null>(currentConfig);
  const pendingDraftRef = useRef<{
    draft: CageConfig;
    patch: Partial<CageConfig> | null;
    mutationEpoch: number;
  } | null>(null);

  if (currentConfig && !pendingDraftRef.current) {
    latestConfigRef.current = currentConfig;
  }

  useEffect(() => {
    return () => {
      if (timerRef.current) window.clearTimeout(timerRef.current);
    };
  }, []);

  const commitConfigSave = useCallback(
    (
      draft: CageConfig,
      patch: Partial<CageConfig> | null,
      draftMutationEpoch: number,
      seq: number,
      toastOnSuccess: boolean
    ): Promise<void> => {
      inFlightCountRef.current += 1;
      const prevFlight = inFlightPromiseRef.current;
      let savePromise: Promise<void> | null = null;
      savePromise = (async () => {
        if (prevFlight) {
          await prevFlight.catch(() => {});
        }
        try {
          let payload = draft;
          if (patch && mutationEpochRef.current !== draftMutationEpoch) {
            try {
              const fresh = await invoke<CageConfig>("get_config");
              payload = { ...fresh, ...patch };
            } catch {
              payload = draft;
            }
          }
          const saved = await invoke<CageConfig>("update_config", { config: payload });
          latestConfigRef.current = saved;
          if (writeSeqRef.current === seq) {
            setStatus((prev) => (prev ? { ...prev, config: saved } : prev));
            if (toastOnSuccess) showToast("配置已保存");
          }
        } catch (e) {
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
        }
      })();
      inFlightPromiseRef.current = savePromise;
      return savePromise;
    },
    [setStatus, showToast]
  );

  const handleSaveConfig = useCallback(
    (next: CageConfig) => {
      const seq = ++writeSeqRef.current;
      const existingPending = pendingDraftRef.current;
      const base = latestConfigRef.current;
      const delta = diffConfigPatch(base, next);
      const mergedPatch =
        existingPending?.patch && delta
          ? { ...existingPending.patch, ...delta }
          : (delta ?? existingPending?.patch ?? null);
      const draftEpoch = existingPending?.mutationEpoch ?? mutationEpochRef.current;
      pendingDraftRef.current = { draft: next, patch: mergedPatch, mutationEpoch: draftEpoch };
      setStatus((prev) => (prev ? { ...prev, config: next } : prev));
      if (timerRef.current) window.clearTimeout(timerRef.current);
      if (IS_DEMO) {
        timerRef.current = window.setTimeout(() => {
          timerRef.current = null;
          pendingDraftRef.current = null;
          if (writeSeqRef.current === seq) {
            showToast("已更新偏好配置");
          }
        }, 350);
        return;
      }
      timerRef.current = window.setTimeout(() => {
        timerRef.current = null;
        const item = pendingDraftRef.current;
        pendingDraftRef.current = null;
        void commitConfigSave(
          item?.draft ?? next,
          item?.patch ?? mergedPatch,
          item?.mutationEpoch ?? draftEpoch,
          seq,
          true
        );
      }, 350);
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
        await commitConfigSave(pending.draft, pending.patch, pending.mutationEpoch, seq, false);
      }
    }
    if (!flushedAny) {
      writeSeqRef.current += 1;
    }
  }, [commitConfigSave]);

  const runSerializedConfigMutation = useCallback(
    async <T,>(
      fn: () => Promise<T>,
      applyResult?: (res: T, isLatestConfig: boolean) => void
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
