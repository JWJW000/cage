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
  setStatus: Dispatch<SetStateAction<StatusSnapshot | null>>;
  showToast: (text: string, tone?: ToastMsg["tone"], undoId?: string) => void;
}

export function useConfigSaver({ setStatus, showToast }: UseConfigSaverDeps) {
  const timerRef = useRef<number | null>(null);
  const writeSeqRef = useRef(0);
  const inFlightCountRef = useRef(0);
  const inFlightPromiseRef = useRef<Promise<void> | null>(null);
  const pendingDraftRef = useRef<CageConfig | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current) window.clearTimeout(timerRef.current);
    };
  }, []);

  const commitConfigSave = useCallback(
    (draft: CageConfig, seq: number, toastOnSuccess: boolean): Promise<void> => {
      inFlightCountRef.current += 1;
      const prevFlight = inFlightPromiseRef.current;
      let savePromise: Promise<void> | null = null;
      savePromise = (async () => {
        if (prevFlight) {
          await prevFlight.catch(() => {});
        }
        try {
          const saved = await invoke<CageConfig>("update_config", { config: draft });
          if (writeSeqRef.current === seq) {
            setStatus((prev) => (prev ? { ...prev, config: saved } : prev));
            if (toastOnSuccess) showToast("配置已保存");
          }
        } catch (e) {
          if (writeSeqRef.current === seq) {
            showToast(`保存配置失败：${String(e)}`, "err");
            try {
              const fresh = await invoke<CageConfig>("get_config");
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
      pendingDraftRef.current = next;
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
        pendingDraftRef.current = null;
        void commitConfigSave(next, seq, true);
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
      const draft = pendingDraftRef.current;
      pendingDraftRef.current = null;
      if (draft && !IS_DEMO && IS_TAURI) {
        const seq = ++writeSeqRef.current;
        flushedAny = true;
        await commitConfigSave(draft, seq, false);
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
