import { useCallback, useEffect, useRef, useState } from "react";

export interface ToastState {
  message: string;
  tone: "error" | "info";
}

export function useToast(durationMs = 3600) {
  const [toast, setToast] = useState<ToastState | null>(null);
  const timerRef = useRef<number | null>(null);

  const notify = useCallback(
    (msg: string, isError = false) => {
      const trimmed = msg.trim();
      if (!trimmed) return;
      setToast({ message: trimmed, tone: isError ? "error" : "info" });
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      timerRef.current = window.setTimeout(() => {
        timerRef.current = null;
        setToast(null);
      }, durationMs);
    },
    [durationMs],
  );

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
        timerRef.current = null;
      }
    };
  }, []);

  return { toast, notify };
}
