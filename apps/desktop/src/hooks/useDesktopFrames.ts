import { useCallback, useRef, useState } from "react";
import type { RemoteDesktopController } from "../components/RemoteDesktopPane";
import { omitKey, pushBoundedDesktopFrame } from "./sessionHelpers";

export function useDesktopFrames() {
  const desktopControllersRef = useRef<Map<string, RemoteDesktopController>>(new Map());
  const pendingDesktopFramesRef = useRef<Map<string, Uint8Array[]>>(new Map());

  const [desktopScaleBySession, setDesktopScaleBySession] = useState<
    Record<string, "fit" | "actual">
  >({});
  const [desktopViewOnlyBySession, setDesktopViewOnlyBySession] = useState<
    Record<string, boolean>
  >({});
  const [desktopResBySession, setDesktopResBySession] = useState<
    Record<string, { width: number; height: number }>
  >({});

  const registerDesktopController = useCallback(
    (sessionId: string, ctrl: RemoteDesktopController | null) => {
      if (ctrl) {
        desktopControllersRef.current.set(sessionId, ctrl);
        const queued = pendingDesktopFramesRef.current.get(sessionId);
        if (queued && queued.length > 0) {
          pendingDesktopFramesRef.current.delete(sessionId);
          for (const frame of queued) {
            ctrl.pushFrame(frame);
          }
        }
      } else {
        desktopControllersRef.current.delete(sessionId);
      }
    },
    [],
  );

  const makeDesktopFrameHandler = useCallback(() => {
    let resolvedSessionId: string | null = null;
    const earlyFrames: Uint8Array[] = [];
    const onFrame = (bytes: Uint8Array) => {
      if (resolvedSessionId) {
        const ctrl = desktopControllersRef.current.get(resolvedSessionId);
        if (ctrl) {
          ctrl.pushFrame(bytes);
          return;
        }
        const q = pendingDesktopFramesRef.current.get(resolvedSessionId) ?? [];
        pushBoundedDesktopFrame(q, bytes, 512);
        pendingDesktopFramesRef.current.set(resolvedSessionId, q);
      } else {
        pushBoundedDesktopFrame(earlyFrames, bytes, 256);
      }
    };
    const bindSession = (sessionId: string) => {
      resolvedSessionId = sessionId;
      if (earlyFrames.length === 0) return;
      const ctrl = desktopControllersRef.current.get(sessionId);
      if (ctrl) {
        for (const f of earlyFrames) ctrl.pushFrame(f);
      } else {
        const existing = pendingDesktopFramesRef.current.get(sessionId) ?? [];
        const merged: Uint8Array[] = [];
        for (const f of earlyFrames) pushBoundedDesktopFrame(merged, f, 512);
        for (const f of existing) pushBoundedDesktopFrame(merged, f, 512);
        pendingDesktopFramesRef.current.set(sessionId, merged);
      }
      earlyFrames.length = 0;
    };
    return { onFrame, bindSession };
  }, []);

  const recordDesktopResolution = useCallback((sessionId: string, width: number, height: number) => {
    setDesktopResBySession((prev) => {
      const cur = prev[sessionId];
      if (cur && cur.width === width && cur.height === height) return prev;
      return { ...prev, [sessionId]: { width, height } };
    });
  }, []);

  const toggleDesktopScale = useCallback((sessionId: string) => {
    setDesktopScaleBySession((prev) => ({
      ...prev,
      [sessionId]: (prev[sessionId] ?? "fit") === "fit" ? "actual" : "fit",
    }));
  }, []);

  const toggleDesktopViewOnly = useCallback((sessionId: string) => {
    setDesktopViewOnlyBySession((prev) => ({
      ...prev,
      [sessionId]: !prev[sessionId],
    }));
  }, []);

  const dropPendingFrames = useCallback((sessionId: string) => {
    pendingDesktopFramesRef.current.delete(sessionId);
  }, []);

  const cleanupDesktopSession = useCallback((sessionId: string) => {
    pendingDesktopFramesRef.current.delete(sessionId);
    setDesktopScaleBySession((prev) => omitKey(prev, sessionId));
    setDesktopViewOnlyBySession((prev) => omitKey(prev, sessionId));
    setDesktopResBySession((prev) => omitKey(prev, sessionId));
  }, []);

  const focusDesktop = useCallback((sessionId: string) => {
    desktopControllersRef.current.get(sessionId)?.focus();
  }, []);

  const sendCtrlAltDel = useCallback((sessionId: string) => {
    desktopControllersRef.current.get(sessionId)?.sendCtrlAltDel();
  }, []);

  const pasteDesktopClipboard = useCallback((sessionId: string) => {
    void desktopControllersRef.current.get(sessionId)?.pasteClipboardText();
  }, []);

  const requestDesktopFullscreen = useCallback((sessionId: string) => {
    desktopControllersRef.current.get(sessionId)?.requestFullscreen();
  }, []);

  return {
    desktopScaleBySession,
    desktopViewOnlyBySession,
    desktopResBySession,
    registerDesktopController,
    makeDesktopFrameHandler,
    recordDesktopResolution,
    toggleDesktopScale,
    toggleDesktopViewOnly,
    dropPendingFrames,
    cleanupDesktopSession,
    focusDesktop,
    sendCtrlAltDel,
    pasteDesktopClipboard,
    requestDesktopFullscreen,
  };
}
