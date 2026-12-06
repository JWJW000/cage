import { useCallback, useEffect, useRef, type Dispatch, type SetStateAction } from "react";
import { invoke } from "@tauri-apps/api/core";
import { IS_DEMO, IS_TAURI } from "../lib/demoDlp";
import type { ToastMsg } from "../lib/viewRegistry";
import type { CageConfig, StatusSnapshot } from "../types";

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
      let savePromise: Promise<void> | null = null;
      savePromise = (async () => {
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
    if (timerRef.current) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    if (inFlightPromiseRef.current) {
      await inFlightPromiseRef.current;
    }
    const draft = pendingDraftRef.current;
    pendingDraftRef.current = null;
    if (draft && !IS_DEMO && IS_TAURI) {
      const seq = ++writeSeqRef.current;
      await commitConfigSave(draft, seq, false);
    } else {
      writeSeqRef.current += 1;
    }
  }, [commitConfigSave]);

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
    flushPendingConfigSave,
    snapshotConfigWriteSeq,
    hasPendingConfigSave,
  };
}
