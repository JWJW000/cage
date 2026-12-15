import { Eye, Loader2, RotateCw, WifiOff } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { desktopSendInput } from "../api";
import { Button } from "./ui";
import {
  DESKTOP_FRAME_CLIPBOARD,
  DESKTOP_FRAME_COPY_RECT,
  DESKTOP_FRAME_H264_CHUNK,
  DESKTOP_FRAME_H264_CONFIG,
  DESKTOP_FRAME_HEVC_CONFIG,
  DESKTOP_FRAME_JPEG_RECT,
  DESKTOP_FRAME_RESIZE,
  DESKTOP_FRAME_RGBA_RECT,
  DESKTOP_FRAME_STATUS,
} from "../types";

function buildAvcCodecString(avcc: Uint8Array): string {
  if (avcc.byteLength >= 4 && avcc[0] === 1) {
    const hex = (b: number) => b.toString(16).padStart(2, "0");
    return `avc1.${hex(avcc[1])}${hex(avcc[2])}${hex(avcc[3])}`;
  }
  return "avc1.640028";
}

function reverseBits32(val: number): number {
  let v = val >>> 0;
  let out = 0;
  for (let i = 0; i < 32; i++) {
    out = ((out << 1) | (v & 1)) >>> 0;
    v >>>= 1;
  }
  return out >>> 0;
}

function buildHevcCodecString(hvcc: Uint8Array): string {
  if (hvcc.byteLength >= 13 && hvcc[0] === 1) {
    const b1 = hvcc[1];
    const profileSpace = ["", "A", "B", "C"][(b1 >> 6) & 0x03] ?? "";
    const tierChar = (b1 & 0x20) !== 0 ? "H" : "L";
    const profileIdc = b1 & 0x1f;
    const compatRaw =
      (((hvcc[2] << 24) >>> 0) | (hvcc[3] << 16) | (hvcc[4] << 8) | hvcc[5]) >>> 0;
    const compatHex = reverseBits32(compatRaw).toString(16);
    const levelIdc = hvcc[12];
    const constraints: string[] = [];
    for (let i = 6; i <= 11; i++) {
      constraints.push(hvcc[i].toString(16).toUpperCase());
    }
    while (constraints.length > 1 && constraints[constraints.length - 1] === "0") {
      constraints.pop();
    }
    return `hvc1.${profileSpace}${profileIdc}.${compatHex}.${tierChar}${levelIdc}.${constraints.join(".")}`;
  }
  return "hvc1.1.6.L123.B0";
}

let cachedHevcSupportPromise: Promise<boolean> | null = null;

export function detectHardwareHevcSupport(): Promise<boolean> {
  if (cachedHevcSupportPromise) return cachedHevcSupportPromise;
  cachedHevcSupportPromise = (async () => {
    if (
      typeof VideoDecoder === "undefined" ||
      typeof VideoDecoder.isConfigSupported !== "function"
    ) {
      return false;
    }
    try {
      const res = await VideoDecoder.isConfigSupported({
        codec: "hvc1.1.6.L123.B0",
        codedWidth: 1920,
        codedHeight: 1080,
        hardwareAcceleration: "prefer-hardware",
        optimizeForLatency: true,
      });
      return Boolean(res?.supported);
    } catch {
      return false;
    }
  })();
  return cachedHevcSupportPromise;
}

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
  exitReason?: string | null;
  onReconnect?: () => void;
  onResolutionChange?: (width: number, height: number) => void;
  onRemoteClipboard?: (text: string) => void;
  onFocus?: () => void;
  registerController: (sessionId: string, ctrl: RemoteDesktopController | null) => void;
}

const textDecoder = new TextDecoder();

export function RemoteDesktopPane({
  sessionId,
  protocol,
  initialWidth,
  initialHeight,
  visible,
  scaleMode,
  viewOnly,
  exited,
  exitReason,
  onReconnect,
  onResolutionChange,
  onRemoteClipboard,
  onFocus,
  registerController,
}: RemoteDesktopPaneProps) {
  const isStream = protocol.toLowerCase() === "stream";
  const isRdp = protocol.toLowerCase() === "rdp";
  const viewportRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const ctxRef = useRef<CanvasRenderingContext2D | null>(null);
  const decoderRef = useRef<VideoDecoder | null>(null);
  const lastKeyframeReqAtRef = useRef<number>(0);
  const hasFrameRef = useRef<boolean>(false);
  const needsKeyFrameRef = useRef<boolean>(true);
  const lastAvccKeyRef = useRef<string>("");
  const wheelAccumRef = useRef<{ x: number; y: number }>({ x: 0, y: 0 });
  const sizeRef = useRef<{ width: number; height: number }>({
    width: initialWidth || 1280,
    height: initialHeight || 800,
  });
  const [hasFrame, setHasFrame] = useState(false);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  const pendingMoveRef = useRef<{ x: number; y: number } | null>(null);
  const moveTimerRef = useRef<number | null>(null);
  const lastMoveSentAtRef = useRef<number>(0);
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

  const markHasFrame = useCallback(() => {
    if (!hasFrameRef.current) {
      hasFrameRef.current = true;
      setHasFrame(true);
    }
  }, []);

  const requestKeyframeDebounced = useCallback(() => {
    const now = performance.now();
    if (now - lastKeyframeReqAtRef.current < 2000) return;
    lastKeyframeReqAtRef.current = now;
    void desktopSendInput(sessionId, { type: "refresh" }).catch(() => {});
  }, [sessionId]);

  const drawVideoFrameNow = useCallback(
    (frame: VideoFrame) => {
      try {
        const targetCanvas = canvasRef.current;
        const targetCtx = ensureContext();
        if (targetCanvas && targetCtx) {
          const fw = frame.displayWidth || frame.codedWidth || targetCanvas.width;
          const fh = frame.displayHeight || frame.codedHeight || targetCanvas.height;
          if (fw > 0 && fh > 0 && (targetCanvas.width !== fw || targetCanvas.height !== fh)) {
            targetCanvas.width = fw;
            targetCanvas.height = fh;
            sizeRef.current = { width: fw, height: fh };
            onResolutionChangeRef.current?.(fw, fh);
          }
          targetCtx.drawImage(frame, 0, 0, targetCanvas.width, targetCanvas.height);
          markHasFrame();
        }
      } finally {
        frame.close();
      }
    },
    [ensureContext, markHasFrame],
  );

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

      if (tag === DESKTOP_FRAME_H264_CONFIG || tag === DESKTOP_FRAME_HEVC_CONFIG) {
        if (bytes.byteLength <= 5) return;
        const isHevc = tag === DESKTOP_FRAME_HEVC_CONFIG;
        const w = dv.getUint16(1, true);
        const h = dv.getUint16(3, true);
        const desc = bytes.slice(5);
        if (w > 0 && h > 0 && (canvas.width !== w || canvas.height !== h)) {
          canvas.width = w;
          canvas.height = h;
          sizeRef.current = { width: w, height: h };
          onResolutionChangeRef.current?.(w, h);
        }
        if (typeof VideoDecoder === "undefined") {
          setStatusNotice("当前环境不支持 WebCodecs 硬解");
          return;
        }
        const codec = isHevc ? buildHevcCodecString(desc) : buildAvcCodecString(desc);
        const avccKey = `${isHevc ? "hevc" : "h264"}:${w}x${h}:${codec}:${desc.byteLength}`;
        if (
          decoderRef.current &&
          decoderRef.current.state === "configured" &&
          lastAvccKeyRef.current === avccKey
        ) {
          return;
        }
        try {
          if (decoderRef.current && decoderRef.current.state !== "closed") {
            decoderRef.current.close();
          }
        } catch {
          // Ignore close errors
        }
        const decoder = new VideoDecoder({
          output: (frame) => {
            drawVideoFrameNow(frame);
          },
          error: () => {
            decoderRef.current = null;
            lastAvccKeyRef.current = "";
            needsKeyFrameRef.current = true;
            requestKeyframeDebounced();
          },
        });
        try {
          decoder.configure({
            codec,
            description: desc,
            codedWidth: w || undefined,
            codedHeight: h || undefined,
            optimizeForLatency: true,
            hardwareAcceleration: "prefer-hardware",
          });
          decoderRef.current = decoder;
          lastAvccKeyRef.current = avccKey;
          needsKeyFrameRef.current = true;
        } catch {
          setStatusNotice(`初始化 ${isHevc ? "HEVC" : "H.264"} 硬件解码器失败`);
        }
        return;
      }

      if (tag === DESKTOP_FRAME_H264_CHUNK) {
        if (bytes.byteLength <= 10 || typeof EncodedVideoChunk === "undefined") return;
        const decoder = decoderRef.current;
        if (!decoder || decoder.state !== "configured") return;
        const isKey = (bytes[1] & 1) !== 0;
        if (needsKeyFrameRef.current && !isKey) return;
        if (!isKey && decoder.decodeQueueSize > 16) {
          needsKeyFrameRef.current = true;
          requestKeyframeDebounced();
          return;
        }
        const tsLow = dv.getUint32(2, true);
        const tsHigh = dv.getUint32(6, true);
        const tsUs = tsHigh * 4294967296 + tsLow;
        try {
          const chunk = new EncodedVideoChunk({
            type: isKey ? "key" : "delta",
            timestamp: tsUs,
            data: bytes.subarray(10),
          });
          decoder.decode(chunk);
          if (isKey) needsKeyFrameRef.current = false;
        } catch {
          needsKeyFrameRef.current = true;
          requestKeyframeDebounced();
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
    [drawVideoFrameNow, ensureContext, requestKeyframeDebounced],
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
      const scale = isStream ? Math.min(window.devicePixelRatio || 1, 2) : 1;
      const maxW = isStream ? 2560 : 3840;
      const maxH = isStream ? 1600 : 2160;
      const targetW = Math.max(640, Math.min(maxW, Math.round(rect.width * scale) & ~1));
      const targetH = Math.max(480, Math.min(maxH, Math.round(rect.height * scale) & ~1));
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
  }, [exited, isStream, scaleMode, sessionId, visible]);

  useEffect(() => {
    return () => {
      if (moveTimerRef.current !== null) {
        window.clearTimeout(moveTimerRef.current);
        moveTimerRef.current = null;
      }
      if (decoderRef.current && decoderRef.current.state !== "closed") {
        try {
          decoderRef.current.close();
        } catch {
          // Ignore
        }
      }
      decoderRef.current = null;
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

  const cancelPendingPointerMove = useCallback(() => {
    pendingMoveRef.current = null;
    if (moveTimerRef.current !== null) {
      window.clearTimeout(moveTimerRef.current);
      moveTimerRef.current = null;
    }
  }, []);

  const sendPointerMoveNow = useCallback(
    (pt: { x: number; y: number }) => {
      lastMoveSentAtRef.current = performance.now();
      void desktopSendInput(sessionId, { type: "mouse_move", x: pt.x, y: pt.y }).catch(() => {});
    },
    [sessionId],
  );

  const flushPendingPointerMove = useCallback(() => {
    moveTimerRef.current = null;
    const pt = pendingMoveRef.current;
    pendingMoveRef.current = null;
    if (!pt || viewOnly || exited) return;
    sendPointerMoveNow(pt);
  }, [exited, sendPointerMoveNow, viewOnly]);

  const handlePointerMove = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (viewOnly || exited) return;
    const pt = toRemoteCoords(e.clientX, e.clientY);
    const now = performance.now();
    const elapsed = now - lastMoveSentAtRef.current;
    if (elapsed >= 8 && moveTimerRef.current === null) {
      pendingMoveRef.current = null;
      sendPointerMoveNow(pt);
      return;
    }
    pendingMoveRef.current = pt;
    if (moveTimerRef.current === null) {
      const delay = Math.max(1, Math.ceil(8 - elapsed));
      moveTimerRef.current = window.setTimeout(flushPendingPointerMove, delay);
    }
  };

  const handlePointerDown = (e: React.PointerEvent<HTMLCanvasElement>) => {
    canvasRef.current?.focus();
    onFocus?.();
    if (viewOnly || exited) return;
    e.preventDefault();
    cancelPendingPointerMove();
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
    cancelPendingPointerMove();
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
    const scale = e.deltaMode === 1 ? 32 : e.deltaMode === 2 ? 400 : 1;
    const rawX = e.deltaX * scale;
    const rawY = e.deltaY * scale;

    if (isStream) {
      const clampPx = (v: number) => Math.max(-1200, Math.min(1200, Math.round(v)));
      const dx = clampPx(rawX);
      const dy = clampPx(rawY);
      if (dx === 0 && dy === 0) return;
      void desktopSendInput(sessionId, {
        type: "mouse_wheel",
        x,
        y,
        delta_x: dx,
        delta_y: dy,
      }).catch(() => {});
      return;
    }

    wheelAccumRef.current.x += rawX;
    wheelAccumRef.current.y += rawY;
    const step = 36;
    const sendX = Math.trunc(wheelAccumRef.current.x / step) * step;
    const sendY = Math.trunc(wheelAccumRef.current.y / step) * step;
    if (sendX === 0 && sendY === 0) return;
    wheelAccumRef.current.x -= sendX;
    wheelAccumRef.current.y -= sendY;
    const clampDelta = (v: number) => Math.max(-1200, Math.min(1200, v));
    void desktopSendInput(sessionId, {
      type: "mouse_wheel",
      x,
      y,
      delta_x: clampDelta(sendX),
      delta_y: clampDelta(sendY),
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
        if (isStream) {
          void (async () => {
            await pasteClipboardText();
            await desktopSendInput(sessionId, {
              type: "key",
              code: "KeyV",
              key: "v",
              pressed: true,
            }).catch(() => {});
            await desktopSendInput(sessionId, {
              type: "key",
              code: "KeyV",
              key: "v",
              pressed: false,
            }).catch(() => {});
          })();
        } else {
          void pasteClipboardText();
        }
        return;
      }
      if (isRdp && lower === "c") {
        e.preventDefault();
        e.stopPropagation();
        void (async () => {
          await desktopSendInput(sessionId, {
            type: "key",
            code: "ControlLeft",
            key: "Control",
            pressed: true,
          }).catch(() => {});
          await desktopSendInput(sessionId, {
            type: "key",
            code: "KeyC",
            key: "c",
            pressed: true,
          }).catch(() => {});
          await desktopSendInput(sessionId, {
            type: "key",
            code: "KeyC",
            key: "c",
            pressed: false,
          }).catch(() => {});
          await desktopSendInput(sessionId, {
            type: "key",
            code: "ControlLeft",
            key: "Control",
            pressed: false,
          }).catch(() => {});
        })();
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
      if (
        lower === "k" ||
        lower === "," ||
        lower === "w" ||
        lower === "t" ||
        lower === "v" ||
        (isRdp && lower === "c")
      ) {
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

      {exited && (
        <div className="desktop-exited-overlay" data-testid="desktop-exited-overlay">
          <WifiOff size={20} />
          <span className="desktop-exited-title">连接已断开</span>
          {exitReason && exitReason !== "用户主动断开" && (
            <span className="desktop-exited-reason mono">{exitReason}</span>
          )}
          {onReconnect && (
            <Button
              variant="primary"
              size="sm"
              data-testid="desktop-overlay-reconnect-btn"
              onClick={(e) => {
                e.stopPropagation();
                onReconnect();
              }}
            >
              <RotateCw size={13} />
              重新连接
            </Button>
          )}
        </div>
      )}

      {hasFrame && statusNotice && !exited && (
        <div className="desktop-status-pill" data-testid="desktop-status-pill">
          <span>{statusNotice}</span>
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
