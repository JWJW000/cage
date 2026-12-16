import { useCallback, useEffect, useRef, useState } from "react";
import {
  checkForUpdates,
  getAppVersion,
  installPendingUpdate,
  subscribeUpdateProgress,
} from "../api";
import {
  parseIpcError,
  type UpdateCheckResult,
  type UpdateProgressEvent,
} from "../types";

export function useUpdater(autoCheckUpdates?: boolean) {
  const [appVersion, setAppVersion] = useState("0.16.0");
  const [updateInfo, setUpdateInfo] = useState<UpdateCheckResult | null>(null);
  const [updateProgress, setUpdateProgress] = useState<UpdateProgressEvent | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [installingUpdate, setInstallingUpdate] = useState(false);
  const [updateError, setUpdateError] = useState<string | null>(null);
  const autoCheckedRef = useRef(false);

  useEffect(() => {
    void getAppVersion().then(setAppVersion).catch(() => {});
  }, []);

  const handleCheckUpdates = useCallback(async (silent = false) => {
    setCheckingUpdate(true);
    setUpdateError(null);
    try {
      const res = await checkForUpdates();
      setUpdateInfo(res);
    } catch (err) {
      if (!silent) {
        setUpdateError(parseIpcError(err).message);
      }
    } finally {
      setCheckingUpdate(false);
    }
  }, []);

  const handleInstallUpdate = useCallback(async () => {
    setInstallingUpdate(true);
    setUpdateError(null);
    setUpdateProgress({ phase: "downloading", downloaded_bytes: 0, total_bytes: null });
    try {
      await installPendingUpdate();
    } catch (err) {
      setUpdateError(parseIpcError(err).message);
      setInstallingUpdate(false);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    let cleanup: (() => void) | undefined;
    void subscribeUpdateProgress((evt) => {
      setUpdateProgress(evt);
      if (evt.phase === "error") {
        setInstallingUpdate(false);
        if (evt.message) setUpdateError(evt.message);
      } else if (evt.phase === "ready") {
        setInstallingUpdate(false);
      }
    })
      .then((fn) => {
        if (cancelled) fn();
        else cleanup = fn;
      })
      .catch(() => {});
    return () => {
      cancelled = true;
      cleanup?.();
    };
  }, []);

  // Strictly opt-in startup check: zero outbound calls unless user enables auto_check_updates
  useEffect(() => {
    if (!autoCheckUpdates || autoCheckedRef.current) return;
    autoCheckedRef.current = true;
    const timer = window.setTimeout(() => {
      void handleCheckUpdates(true);
    }, 2500);
    return () => window.clearTimeout(timer);
  }, [autoCheckUpdates, handleCheckUpdates]);

  return {
    appVersion,
    updateInfo,
    updateProgress,
    checkingUpdate,
    installingUpdate,
    updateError,
    handleCheckUpdates,
    handleInstallUpdate,
  };
}
