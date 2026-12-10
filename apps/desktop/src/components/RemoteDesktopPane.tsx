import { Eye, Loader2 } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { desktopSendInput } from "../api";
import {
  DESKTOP_FRAME_CLIPBOARD,
  DESKTOP_FRAME_COPY_RECT,
  DESKTOP_FRAME_JPEG_RECT,
  DESKTOP_FRAME_RESIZE,
  DESKTOP_FRAME_RGBA_RECT,
  DESKTOP_FRAME_STATUS,
} from "../types";

export interface RemoteDesktopController {
  pushFrame: (bytes: Uint8Array) => void;
  focus: () => void;
  requestFullscreen: () => void;
  sendCtrlAltDel: () => void;
  pasteClipboardText: () => Promise<void>;
  refresh: () => void;
}

interface RemoteDesktopPaneProps {
  sessionId: string;
  protocol: string;
  initialWidth?: number | null;
  initialHeight?: number | null;
  visible: boolean;
  scaleMode: "fit" | "actual";
  viewOnly: boolean;
  exited: boolean;
  onResolutionChange?: (width: number, height: number) => void;
  onRemoteClipboard?: (text: string) => void;
  onFocus?: () => void;
  registerController: (sessionId: string, ctrl: RemoteDesktopController | null) => void;
}

const textDecoder = new TextDecoder();

export function RemoteDesktopPane({
  sessionId,
  initialWidth,
  initialHeight,
  visible,
  scaleMode,
  viewOnly,
  exited,
  onResolutionChange,
  onRemoteClipboard,
  onFocus,
  registerController,
}: RemoteDesktopPaneProps) {
  const viewportRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const ctxRef = useRef<CanvasRenderingContext2D | null>(null);
  const sizeRef = useRef<{ width: number; height: number }>({
    width: initialWidth || 1280,
    height: initialHeight || 800,
  });
  const [hasFrame, setHasFrame] = useState(false);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  const pendingMoveRef = useRef<{ x: number; y: number } | null>(null);
  const moveRafRef = useRef<number | null>(null);
  const resizeTimerRef = useRef<number | null>(null);
  const lastRequestedResizeRef = useRef<{ width: number; height: number } | null>(null);

  const onResolutionChangeRef = useRef(onResolutionChange);
  onResolutionChangeRef.current = onResolutionChange;
  const onRemoteClipboardRef = useRef(onRemoteClipboard);
  onRemoteClipboardRef.current = onRemoteClipboard;

  const ensureContext = useCallback((): CanvasRenderingContext2D | null => {
    if (ctxRef.current) return ctxRef.current;
    const canvas = canvasRef.current;
    if (!canvas) return null;
    const ctx = canvas.getContext("2d", { alpha: false });
    ctxRef.current = ctx;
    return ctx;
  }, []);

  const pushFrame = useCallback(
    (bytes: Uint8Array) => {
      if (bytes.byteLength < 1) return;
      const canvas = canvasRef.current;
      const ctx = ensureContext();
      if (!canvas || !ctx) return;

      const tag = bytes[0];
      const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

      if (tag === DESKTOP_FRAME_RESIZE) {
        if (bytes.byteLength < 5) return;
        const w = dv.getUint16(1, true);
        const h = dv.getUint16(3, true);
        if (w === 0 || h === 0) return;
        if (canvas.width !== w || canvas.height !== h) {
          canvas.width = w;
          canvas.height = h;
        }
        sizeRef.current = { width: w, height: h };
        onResolutionChangeRef.current?.(w, h);
        return;
      }

      if (tag === DESKTOP_FRAME_RGBA_RECT) {
        if (bytes.byteLength < 9) return;
        const x = dv.getUint16(1, true);
        const y = dv.getUint16(3, true);
        const w = dv.getUint16(5, true);
        const h = dv.getUint16(7, true);
        const expected = w * h * 4;
        if (w === 0 || h === 0 || bytes.byteLength < 9 + expected) return;

        // Ensure canvas is at least big enough for incoming rect
        if (canvas.width < x + w || canvas.height < y + h) {
          const nextW = Math.max(canvas.width, x + w);
          const nextH = Math.max(canvas.height, y + h);
          const snapshot =
            canvas.width > 0 && canvas.height > 0
              ? ctx.getImageData(0, 0, canvas.width, canvas.height)
              : null;
          canvas.width = nextW;
          canvas.height = nextH;
          if (snapshot) ctx.putImageData(snapshot, 0, 0);
          sizeRef.current = { width: nextW, height: nextH };
          onResolutionChangeRef.current?.(nextW, nextH);
        }

        const pixelCopy = new Uint8ClampedArray(expected);
        pixelCopy.set(bytes.subarray(9, 9 + expected));
        const imgData = new ImageData(pixelCopy, w, h);
        ctx.putImageData(imgData, x, y);
        setHasFrame(true);
        return;
      }

      if (tag === DESKTOP_FRAME_COPY_RECT) {
        if (bytes.byteLength < 13) return;
        const srcX = dv.getUint16(1, true);
        const srcY = dv.getUint16(3, true);
        const dstX = dv.getUint16(5, true);
        const dstY = dv.getUint16(7, true);
        const w = dv.getUint16(9, true);
        const h = dv.getUint16(11, true);
        if (w === 0 || h === 0) return;
        ctx.drawImage(canvas, srcX, srcY, w, h, dstX, dstY, w, h);
        setHasFrame(true);
        return;
      }

      if (tag === DESKTOP_FRAME_JPEG_RECT) {
        if (bytes.byteLength < 10) return;
        const x = dv.getUint16(1, true);
        const y = dv.getUint16(3, true);
        const w = dv.getUint16(5, true);
        const h = dv.getUint16(7, true);
        const jpegSlice = bytes.slice(9);
        const blob = new Blob([jpegSlice], { type: "image/jpeg" });
        if (typeof createImageBitmap === "function") {
          void createImageBitmap(blob)
            .then((bmp) => {
              const targetCtx = ensureContext();
              if (targetCtx) {
                targetCtx.drawImage(bmp, x, y, w || bmp.width, h || bmp.height);
                setHasFrame(true);
              }
              bmp.close();
            })
            .catch(() => {});
        }
        return;
      }

      if (tag === DESKTOP_FRAME_CLIPBOARD) {
        const text = textDecoder.decode(bytes.subarray(1));
        if (text) {
          void navigator.clipboard?.writeText(text).catch(() => {});
          onRemoteClipboardRef.current?.(text);
        }
        return;
      }

      if (tag === DESKTOP_FRAME_STATUS) {
        const text = textDecoder.decode(bytes.subarray(1)).trim();
        setStatusNotice(text || null);
      }
    },
    [ensureContext],
  );

  const pasteClipboardText = useCallback(async () => {
    if (viewOnly || exited) return;
    try {
      const text = await navigator.clipboard?.readText();
      if (!text) return;
      await desktopSendInput(sessionId, { type: "clipboard_text", text });
    } catch {
      // Clipboard read denied or unavailable
    }
  }, [exited, sessionId, viewOnly]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (canvas && canvas.width !== sizeRef.current.width) {
      canvas.width = sizeRef.current.width;
      canvas.height = sizeRef.current.height;
    }
    const ctrl: RemoteDesktopController = {
      pushFrame,
      focus: () => canvasRef.current?.focus(),
      requestFullscreen: () => {
        const el = viewportRef.current;
        if (!el) return;
        if (document.fullscreenElement) {
          void document.exitFullscreen().catch(() => {});
        } else {
          void el.requestFullscreen?.().catch(() => {});
        }
      },
      sendCtrlAltDel: () => {
        if (viewOnly || exited) return;
        void desktopSendInput(sessionId, { type: "send_ctrl_alt_del" }).catch(() => {});
      },
      pasteClipboardText,
      refresh: () => {
        if (exited) return;
        void desktopSendInput(sessionId, { type: "refresh" }).catch(() => {});
      },
    };
    registerController(sessionId, ctrl);
    return () => {
      registerController(sessionId, null);
    };
  }, [exited, pasteClipboardText, pushFrame, registerController, sessionId, viewOnly]);

  // Dynamic remote desktop resize in fit mode (debounced to avoid resize storms)
  useEffect(() => {
    if (!visible || scaleMode !== "fit" || exited) return;
    const viewport = viewportRef.current;
    if (!viewport || typeof ResizeObserver === "undefined") return;

    const scheduleResize = () => {
      const rect = viewport.getBoundingClientRect();
      if (rect.width < 320 || rect.height < 240) return;
      const targetW = Math.max(640, Math.min(3840, Math.floor(rect.width) & ~1));
      const targetH = Math.max(480, Math.min(2160, Math.floor(rect.height) & ~1));
      const cur = sizeRef.current;
      const last = lastRequestedResizeRef.current ?? cur;
      if (Math.abs(targetW - last.width) < 24 && Math.abs(targetH - last.height) < 24) return;
      if (resizeTimerRef.current !== null) window.clearTimeout(resizeTimerRef.current);
      resizeTimerRef.current = window.setTimeout(() => {
        lastRequestedResizeRef.current = { width: targetW, height: targetH };
        void desktopSendInput(sessionId, {
          type: "resize",
          width: targetW,
          height: targetH,
        }).catch(() => {});
      }, 450);
    };

    const observer = new ResizeObserver(scheduleResize);
    observer.observe(viewport);
    return () => {
      observer.disconnect();
      if (resizeTimerRef.current !== null) {
        window.clearTimeout(resizeTimerRef.current);
        resizeTimerRef.current = null;
      }
    };
  }, [exited, scaleMode, sessionId, visible]);

  useEffect(() => {
    return () => {
      if (moveRafRef.current !== null) cancelAnimationFrame(moveRafRef.current);
    };
  }, []);

  const toRemoteCoords = useCallback((clientX: number, clientY: number): { x: number; y: number } => {
    const canvas = canvasRef.current;
    if (!canvas) return { x: 0, y: 0 };
    const rect = canvas.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return { x: 0, y: 0 };
    const x = Math.round(((clientX - rect.left) / rect.width) * canvas.width);
    const y = Math.round(((clientY - rect.top) / rect.height) * canvas.height);
    return {
      x: Math.max(0, Math.min(canvas.width - 1, x)),
      y: Math.max(0, Math.min(canvas.height - 1, y)),
    };
  }, []);

  const flushPointerMove = useCallback(() => {
    moveRafRef.current = null;
    const pt = pendingMoveRef.current;
    pendingMoveRef.current = null;
    if (!pt || viewOnly || exited) return;
    void desktopSendInput(sessionId, { type: "mouse_move", x: pt.x, y: pt.y }).catch(() => {});
  }, [exited, sessionId, viewOnly]);

  const handlePointerMove = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (viewOnly || exited) return;
    pendingMoveRef.current = toRemoteCoords(e.clientX, e.clientY);
    if (moveRafRef.current === null) {
      moveRafRef.current = requestAnimationFrame(flushPointerMove);
    }
  };

  const handlePointerDown = (e: React.PointerEvent<HTMLCanvasElement>) => {
    canvasRef.current?.focus();
    onFocus?.();
    if (viewOnly || exited) return;
    e.preventDefault();
    try {
      e.currentTarget.setPointerCapture(e.pointerId);
    } catch {
      // Ignore synthetic events in tests
    }
    const { x, y } = toRemoteCoords(e.clientX, e.clientY);
    void desktopSendInput(sessionId, {
      type: "mouse_button",
      x,
      y,
      button: e.button,
      pressed: true,
    }).catch(() => {});
  };

  const handlePointerUp = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (viewOnly || exited) return;
    e.preventDefault();
    try {
      if (e.currentTarget.hasPointerCapture(e.pointerId)) {
        e.currentTarget.releasePointerCapture(e.pointerId);
      }
    } catch {
      // Ignore
    }
    const { x, y } = toRemoteCoords(e.clientX, e.clientY);
    void desktopSendInput(sessionId, {
      type: "mouse_button",
      x,
      y,
      button: e.button,
      pressed: false,
    }).catch(() => {});
  };

  const handleWheel = (e: React.WheelEvent<HTMLCanvasElement>) => {
    if (viewOnly || exited) return;
    e.preventDefault();
    const { x, y } = toRemoteCoords(e.clientX, e.clientY);
    const clampDelta = (v: number) => Math.max(-2400, Math.min(2400, Math.round(v)));
    void desktopSendInput(sessionId, {
      type: "mouse_wheel",
      x,
      y,
      delta_x: clampDelta(e.deltaX),
      delta_y: clampDelta(e.deltaY),
    }).catch(() => {});
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLCanvasElement>) => {
    if (viewOnly || exited) return;
    const lower = e.key.toLowerCase();
    // Preserve core Bastion macOS window shortcuts
    if (e.metaKey && !e.ctrlKey && !e.altKey) {
      if (lower === "k" || lower === "," || lower === "w" || lower === "t") {
        return;
      }
      if (lower === "v") {
        e.preventDefault();
        e.stopPropagation();
        void pasteClipboardText();
        return;
      }
    }
    if (e.nativeEvent.isComposing) return;
    e.preventDefault();
    e.stopPropagation();

    // Non-ASCII single characters (e.g. direct IME commit) use Unicode path
    if (e.key.length === 1 && e.key.charCodeAt(0) > 127 && !e.ctrlKey && !e.altKey && !e.metaKey) {
      void desktopSendInput(sessionId, { type: "unicode_text", text: e.key }).catch(() => {});
      return;
    }

    void desktopSendInput(sessionId, {
      type: "key",
      code: e.code,
      key: e.key,
      pressed: true,
    }).catch(() => {});
  };

  const handleKeyUp = (e: React.KeyboardEvent<HTMLCanvasElement>) => {
    if (viewOnly || exited) return;
    const lower = e.key.toLowerCase();
    if (e.metaKey && !e.ctrlKey && !e.altKey) {
      if (lower === "k" || lower === "," || lower === "w" || lower === "t" || lower === "v") {
        return;
      }
    }
    if (e.nativeEvent.isComposing) return;
    e.preventDefault();
    e.stopPropagation();
    if (e.key.length === 1 && e.key.charCodeAt(0) > 127) return;
    void desktopSendInput(sessionId, {
      type: "key",
      code: e.code,
      key: e.key,
      pressed: false,
    }).catch(() => {});
  };

  return (
    <div
      ref={viewportRef}
      className={`desktop-viewport is-${scaleMode}${viewOnly ? " is-view-only" : ""}`}
      data-testid={`desktop-viewport-${sessionId}`}
      onClick={() => {
        canvasRef.current?.focus();
        onFocus?.();
      }}
    >
      <canvas
        ref={canvasRef}
        tabIndex={0}
        className={`desktop-canvas is-${scaleMode}`}
        data-testid={`desktop-canvas-${sessionId}`}
        onPointerMove={handlePointerMove}
        onPointerDown={handlePointerDown}
        onPointerUp={handlePointerUp}
        onWheel={handleWheel}
        onKeyDown={handleKeyDown}
        onKeyUp={handleKeyUp}
        onContextMenu={(e) => e.preventDefault()}
      />

      {!hasFrame && !exited && (
        <div className="desktop-loading-overlay">
          <Loader2 size={18} className="ui-spin" />
          <span>{statusNotice || "等待画面"}</span>
        </div>
      )}

      {viewOnly && (
        <div className="desktop-view-only-pill" data-testid="desktop-view-only-pill">
          <Eye size={12} />
          <span>仅查看</span>
        </div>
      )}
    </div>
  );
}
