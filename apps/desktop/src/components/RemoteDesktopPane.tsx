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

const DESKTOP_FRAME_WS_URL = 0x0a;
const WS_CLIENT_ACK_TAG = 0xac;
const WS_CLIENT_PAUSE_TAG = 0xad;

interface CachedVideoConfig {
  isHevc: boolean;
  width: number;
  height: number;
  desc: Uint8Array;
  codec: string;
  avccKey: string;
}

const MODIFIER_CODES = new Set([
  "MetaLeft",
  "MetaRight",
  "OSLeft",
  "OSRight",
  "ControlLeft",
  "ControlRight",
  "AltLeft",
  "AltRight",
  "ShiftLeft",
  "ShiftRight",
]);

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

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

function makeRgbaView(
  bytes: Uint8Array,
  offset: number,
  length: number,
): Uint8ClampedArray<ArrayBuffer> {
  if (bytes.buffer instanceof ArrayBuffer) {
    return new Uint8ClampedArray(bytes.buffer, bytes.byteOffset + offset, length);
  }
  const copy = new Uint8ClampedArray(length);
  copy.set(bytes.subarray(offset, offset + length));
  return copy;
}

let cachedHevcSupportPromise: Promise<boolean> | null = null;

const HEVC_SUPPORT_PROBES: ReadonlyArray<VideoDecoderConfig> = [
  {
    codec: "hvc1.1.6.L153.B0",
    codedWidth: 3840,
    codedHeight: 2160,
    hardwareAcceleration: "prefer-hardware",
    optimizeForLatency: true,
  },
  {
    codec: "hvc1.1.6.L150.B0",
    codedWidth: 2560,
    codedHeight: 1440,
    hardwareAcceleration: "prefer-hardware",
    optimizeForLatency: true,
  },
  {
    codec: "hvc1.1.6.L123.B0",
    codedWidth: 1920,
    codedHeight: 1080,
    hardwareAcceleration: "prefer-hardware",
    optimizeForLatency: true,
  },
];

export function detectHardwareHevcSupport(): Promise<boolean> {
  if (cachedHevcSupportPromise) return cachedHevcSupportPromise;
  cachedHevcSupportPromise = (async () => {
    if (
      typeof VideoDecoder === "undefined" ||
      typeof VideoDecoder.isConfigSupported !== "function"
    ) {
      return false;
    }
    for (const probe of HEVC_SUPPORT_PROBES) {
      try {
        const res = await VideoDecoder.isConfigSupported(probe);
        if (res?.supported) {
          return true;
        }
      } catch {
        // Fall through to lower profile level probe
      }
    }
    return false;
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

type WorkerOutboundMessage =
  | { type: "ws_connected" }
  | { type: "has_frame" }
  | { type: "resolution"; width: number; height: number }
  | { type: "clipboard"; text: string }
  | { type: "status"; text: string }
  | { type: "request_keyframe"; urgent: boolean }
  | { type: "fallback_main_ws"; reason?: string };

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
  const imeInputRef = useRef<HTMLInputElement | null>(null);
  const ctxRef = useRef<CanvasRenderingContext2D | null>(null);
  const decoderRef = useRef<VideoDecoder | null>(null);

  const [canvasKey, setCanvasKey] = useState(0);
  const canvasTransferredRef = useRef<boolean>(false);
  const workerRef = useRef<Worker | null>(null);
  const mainWsRef = useRef<WebSocket | null>(null);
  const wsUrlRef = useRef<string | null>(null);
  const wsActiveRef = useRef<boolean>(false);
  const pendingFallbackMainWsUrlRef = useRef<string | null>(null);

  const lastKeyframeReqAtRef = useRef<number>(0);
  const lastUrgentKfAtRef = useRef<number>(0);
  const urgentKfStreakRef = useRef<number>(0);
  const urgentKfTimerRef = useRef<number | null>(null);

  const pendingVideoFrameRef = useRef<VideoFrame | null>(null);
  const videoRafRef = useRef<number | null>(null);

  const drawQueueRef = useRef<Array<() => void | Promise<void>>>([]);
  const drainingDrawRef = useRef<boolean>(false);

  const hasFrameRef = useRef<boolean>(false);
  const needsKeyFrameRef = useRef<boolean>(true);
  const lastAvccKeyRef = useRef<string>("");
  const latestVideoConfigRef = useRef<CachedVideoConfig | null>(null);
  const droppedWhileHiddenRef = useRef<boolean>(false);
  const wheelAccumRef = useRef<{ x: number; y: number }>({ x: 0, y: 0 });
  const sizeRef = useRef<{ width: number; height: number }>({
    width: initialWidth || 1280,
    height: initialHeight || 800,
  });
  const [frameSize, setFrameSize] = useState<{ width: number; height: number }>(() => ({
    width: initialWidth || 1280,
    height: initialHeight || 800,
  }));
  const [devicePixelRatio, setDevicePixelRatio] = useState<number>(() =>
    typeof window !== "undefined" && window.devicePixelRatio > 0 ? window.devicePixelRatio : 1,
  );
  const [documentHidden, setDocumentHidden] = useState<boolean>(() =>
    typeof document !== "undefined" ? Boolean(document.hidden) : false,
  );
  const [hasFrame, setHasFrame] = useState(false);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  const effectiveVisible = visible && !documentHidden;
  const prevEffectiveVisibleRef = useRef<boolean>(effectiveVisible);

  const pendingMoveRef = useRef<{ x: number; y: number } | null>(null);
  const moveTimerRef = useRef<number | null>(null);
  const lastMoveSentAtRef = useRef<number>(0);
  const resizeTimerRef = useRef<number | null>(null);
  const lastRequestedResizeRef = useRef<{ width: number; height: number } | null>(null);

  const pressedKeysRef = useRef<Map<string, string>>(new Map());
  const pressedButtonsRef = useRef<Set<number>>(new Set());
  const lastPointerPosRef = useRef<{ x: number; y: number }>({ x: 0, y: 0 });
  const composingRef = useRef<boolean>(false);

  const visibleRef = useRef(effectiveVisible);
  visibleRef.current = effectiveVisible;
  const exitedRef = useRef(exited);
  exitedRef.current = exited;
  const viewOnlyRef = useRef(viewOnly);
  viewOnlyRef.current = viewOnly;
  const onResolutionChangeRef = useRef(onResolutionChange);
  onResolutionChangeRef.current = onResolutionChange;
  const onRemoteClipboardRef = useRef(onRemoteClipboard);
  onRemoteClipboardRef.current = onRemoteClipboard;

  const updateResolution = useCallback((width: number, height: number) => {
    if (width <= 0 || height <= 0) return;
    const prev = sizeRef.current;
    sizeRef.current = { width, height };
    if (prev.width !== width || prev.height !== height) {
      setFrameSize((cur) =>
        cur.width === width && cur.height === height ? cur : { width, height },
      );
    }
    onResolutionChangeRef.current?.(width, height);
  }, []);

  const ensureContext = useCallback((): CanvasRenderingContext2D | null => {
    if (canvasTransferredRef.current) return null;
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

  const requestKeyframe = useCallback(
    (urgent: boolean) => {
      if (exitedRef.current) return;
      const now = performance.now();
      if (!urgent) {
        if (now - lastKeyframeReqAtRef.current < 2000) return;
        lastKeyframeReqAtRef.current = now;
        void desktopSendInput(sessionId, { type: "refresh" }).catch(() => {});
        return;
      }

      const streak = urgentKfStreakRef.current;
      const minGap = streak === 0 ? 0 : Math.min(1000, 200 * (1 << Math.min(streak - 1, 3)));
      const elapsed = now - lastUrgentKfAtRef.current;
      if (elapsed >= minGap) {
        lastUrgentKfAtRef.current = now;
        urgentKfStreakRef.current = Math.min(streak + 1, 5);
        void desktopSendInput(sessionId, { type: "refresh" }).catch(() => {});
      } else if (urgentKfTimerRef.current === null) {
        const delay = Math.max(10, Math.ceil(minGap - elapsed));
        urgentKfTimerRef.current = window.setTimeout(() => {
          urgentKfTimerRef.current = null;
          if (exitedRef.current) return;
          lastUrgentKfAtRef.current = performance.now();
          urgentKfStreakRef.current = Math.min(urgentKfStreakRef.current + 1, 5);
          void desktopSendInput(sessionId, { type: "refresh" }).catch(() => {});
        }, delay);
      }
    },
    [sessionId],
  );

  const sendMainWsFrameAck = useCallback((tsUs: number) => {
    const sock = mainWsRef.current;
    if (!sock || sock.readyState !== WebSocket.OPEN) return;
    if (!Number.isFinite(tsUs) || tsUs < 0) return;
    const ts = Math.trunc(tsUs);
    const low = ts >>> 0;
    const high = Math.floor(ts / 4294967296) >>> 0;
    const buf = new ArrayBuffer(9);
    const view = new DataView(buf);
    view.setUint8(0, WS_CLIENT_ACK_TAG);
    view.setUint32(1, low, true);
    view.setUint32(5, high, true);
    try {
      sock.send(buf);
    } catch {
      // Ignore close races
    }
  }, []);

  const sendMainWsPauseState = useCallback((paused: boolean) => {
    const sock = mainWsRef.current;
    if (!sock || sock.readyState !== WebSocket.OPEN) return;
    try {
      sock.send(new Uint8Array([WS_CLIENT_PAUSE_TAG, paused ? 1 : 0]));
    } catch {
      // Ignore close races
    }
  }, []);

  const cancelMainPendingVideoFrame = useCallback(() => {
    if (videoRafRef.current !== null) {
      window.cancelAnimationFrame(videoRafRef.current);
      videoRafRef.current = null;
    }
    if (pendingVideoFrameRef.current) {
      pendingVideoFrameRef.current.close();
      pendingVideoFrameRef.current = null;
    }
  }, []);

  const scheduleMainVideoFrame = useCallback(
    (frame: VideoFrame) => {
      sendMainWsFrameAck(frame.timestamp);
      urgentKfStreakRef.current = 0;

      if (!visibleRef.current || exitedRef.current || canvasTransferredRef.current) {
        frame.close();
        return;
      }

      if (pendingVideoFrameRef.current) {
        pendingVideoFrameRef.current.close();
      }
      pendingVideoFrameRef.current = frame;

      if (videoRafRef.current === null) {
        videoRafRef.current = window.requestAnimationFrame(() => {
          videoRafRef.current = null;
          const f = pendingVideoFrameRef.current;
          pendingVideoFrameRef.current = null;
          if (!f) return;
          try {
            const targetCanvas = canvasRef.current;
            const targetCtx = ensureContext();
            if (targetCanvas && targetCtx) {
              const fw = f.displayWidth || f.codedWidth || targetCanvas.width;
              const fh = f.displayHeight || f.codedHeight || targetCanvas.height;
              if (fw > 0 && fh > 0 && (targetCanvas.width !== fw || targetCanvas.height !== fh)) {
                targetCanvas.width = fw;
                targetCanvas.height = fh;
                updateResolution(fw, fh);
              }
              targetCtx.drawImage(f, 0, 0, targetCanvas.width, targetCanvas.height);
              markHasFrame();
            }
          } finally {
            f.close();
          }
        });
      }
    },
    [ensureContext, markHasFrame, sendMainWsFrameAck, updateResolution],
  );

  const configureMainVideoDecoder = useCallback(
    (cfg: CachedVideoConfig) => {
      if (typeof VideoDecoder === "undefined") {
        setStatusNotice("当前环境不支持 WebCodecs 硬解");
        return;
      }
      if (
        decoderRef.current &&
        decoderRef.current.state === "configured" &&
        lastAvccKeyRef.current === cfg.avccKey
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
          scheduleMainVideoFrame(frame);
        },
        error: () => {
          decoderRef.current = null;
          lastAvccKeyRef.current = "";
          needsKeyFrameRef.current = true;
          if (visibleRef.current) {
            requestKeyframe(true);
          }
        },
      });
      try {
        decoder.configure({
          codec: cfg.codec,
          description: cfg.desc,
          codedWidth: cfg.width || undefined,
          codedHeight: cfg.height || undefined,
          optimizeForLatency: true,
          hardwareAcceleration: "prefer-hardware",
        });
        decoderRef.current = decoder;
        lastAvccKeyRef.current = cfg.avccKey;
        needsKeyFrameRef.current = true;
      } catch {
        try {
          if (decoder.state !== "closed") decoder.close();
        } catch {
          // Ignore
        }
        decoderRef.current = null;
        lastAvccKeyRef.current = "";
        setStatusNotice(`初始化 ${cfg.isHevc ? "HEVC" : "H.264"} 硬件解码器失败`);
      }
    },
    [requestKeyframe, scheduleMainVideoFrame],
  );

  const drainMainDrawQueue = useCallback(() => {
    if (drainingDrawRef.current) return;
    drainingDrawRef.current = true;
    void (async () => {
      try {
        while (drawQueueRef.current.length > 0 && !exitedRef.current) {
          const step = drawQueueRef.current.shift();
          if (!step) continue;
          try {
            await step();
          } catch {
            // Ignore single-tile decode errors
          }
        }
      } finally {
        drainingDrawRef.current = false;
        if (drawQueueRef.current.length > 0 && !exitedRef.current) {
          drainMainDrawQueue();
        }
      }
    })();
  }, []);

  const applyMainBinaryFrame = useCallback(
    (bytes: Uint8Array) => {
      if (bytes.byteLength < 1 || canvasTransferredRef.current) return;
      const canvas = canvasRef.current;
      const ctx = ensureContext();
      if (!canvas || !ctx) return;

      const tag = bytes[0];
      const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

      const applyResize = (w: number, h: number) => {
        const c = canvasRef.current;
        if (!c || w === 0 || h === 0) return;
        if (c.width !== w || c.height !== h) {
          c.width = w;
          c.height = h;
        }
        updateResolution(w, h);
      };

      const applyRgba = (
        x: number,
        y: number,
        w: number,
        h: number,
        pixels: Uint8ClampedArray<ArrayBuffer>,
      ) => {
        const c = canvasRef.current;
        const targetCtx = ensureContext();
        if (!c || !targetCtx) return;
        if (c.width < x + w || c.height < y + h) {
          const nextW = Math.max(c.width, x + w);
          const nextH = Math.max(c.height, y + h);
          const snapshot =
            c.width > 0 && c.height > 0 ? targetCtx.getImageData(0, 0, c.width, c.height) : null;
          c.width = nextW;
          c.height = nextH;
          if (snapshot) targetCtx.putImageData(snapshot, 0, 0);
          updateResolution(nextW, nextH);
        }
        const imgData = new ImageData(pixels, w, h);
        targetCtx.putImageData(imgData, x, y);
        markHasFrame();
      };

      const applyCopy = (
        srcX: number,
        srcY: number,
        dstX: number,
        dstY: number,
        w: number,
        h: number,
      ) => {
        const c = canvasRef.current;
        const targetCtx = ensureContext();
        if (!c || !targetCtx || w === 0 || h === 0) return;
        targetCtx.drawImage(c, srcX, srcY, w, h, dstX, dstY, w, h);
        markHasFrame();
      };

      if (tag === DESKTOP_FRAME_RESIZE) {
        if (bytes.byteLength < 5) return;
        const w = dv.getUint16(1, true);
        const h = dv.getUint16(3, true);
        if (!drainingDrawRef.current && drawQueueRef.current.length === 0) {
          applyResize(w, h);
        } else {
          drawQueueRef.current.push(() => applyResize(w, h));
          drainMainDrawQueue();
        }
        return;
      }

      if (tag === DESKTOP_FRAME_RGBA_RECT) {
        if (!visibleRef.current) {
          droppedWhileHiddenRef.current = true;
          return;
        }
        if (bytes.byteLength < 9) return;
        const x = dv.getUint16(1, true);
        const y = dv.getUint16(3, true);
        const w = dv.getUint16(5, true);
        const h = dv.getUint16(7, true);
        const expected = w * h * 4;
        if (w === 0 || h === 0 || bytes.byteLength < 9 + expected) return;

        if (!drainingDrawRef.current && drawQueueRef.current.length === 0) {
          applyRgba(x, y, w, h, makeRgbaView(bytes, 9, expected));
        } else {
          const copied = new Uint8ClampedArray(expected);
          copied.set(bytes.subarray(9, 9 + expected));
          drawQueueRef.current.push(() => applyRgba(x, y, w, h, copied));
          drainMainDrawQueue();
        }
        return;
      }

      if (tag === DESKTOP_FRAME_COPY_RECT) {
        if (!visibleRef.current) {
          droppedWhileHiddenRef.current = true;
          return;
        }
        if (bytes.byteLength < 13) return;
        const srcX = dv.getUint16(1, true);
        const srcY = dv.getUint16(3, true);
        const dstX = dv.getUint16(5, true);
        const dstY = dv.getUint16(7, true);
        const w = dv.getUint16(9, true);
        const h = dv.getUint16(11, true);
        if (!drainingDrawRef.current && drawQueueRef.current.length === 0) {
          applyCopy(srcX, srcY, dstX, dstY, w, h);
        } else {
          drawQueueRef.current.push(() => applyCopy(srcX, srcY, dstX, dstY, w, h));
          drainMainDrawQueue();
        }
        return;
      }

      if (tag === DESKTOP_FRAME_JPEG_RECT) {
        if (!visibleRef.current) {
          droppedWhileHiddenRef.current = true;
          return;
        }
        if (bytes.byteLength < 10 || typeof createImageBitmap !== "function") return;
        const x = dv.getUint16(1, true);
        const y = dv.getUint16(3, true);
        const w = dv.getUint16(5, true);
        const h = dv.getUint16(7, true);
        const blob = new Blob([bytes.slice(9)], { type: "image/jpeg" });
        const bmpPromise = createImageBitmap(blob);
        drawQueueRef.current.push(async () => {
          const bmp = await bmpPromise;
          try {
            const targetCtx = ensureContext();
            if (targetCtx && visibleRef.current) {
              targetCtx.drawImage(bmp, x, y, w || bmp.width, h || bmp.height);
              markHasFrame();
            }
          } finally {
            bmp.close();
          }
        });
        drainMainDrawQueue();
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
          updateResolution(w, h);
        }
        const codec = isHevc ? buildHevcCodecString(desc) : buildAvcCodecString(desc);
        const avccKey = `${isHevc ? "hevc" : "h264"}:${w}x${h}:${codec}:${bytesToHex(desc)}`;
        const cfg: CachedVideoConfig = { isHevc, width: w, height: h, desc, codec, avccKey };
        latestVideoConfigRef.current = cfg;
        if (!visibleRef.current) {
          if (decoderRef.current && lastAvccKeyRef.current !== avccKey) {
            try {
              if (decoderRef.current.state !== "closed") decoderRef.current.close();
            } catch {
              // Ignore
            }
            decoderRef.current = null;
            lastAvccKeyRef.current = "";
          }
          needsKeyFrameRef.current = true;
          droppedWhileHiddenRef.current = true;
          return;
        }
        configureMainVideoDecoder(cfg);
        return;
      }

      if (tag === DESKTOP_FRAME_H264_CHUNK) {
        if (bytes.byteLength <= 10 || typeof EncodedVideoChunk === "undefined") return;
        if (!visibleRef.current) {
          needsKeyFrameRef.current = true;
          droppedWhileHiddenRef.current = true;
          return;
        }
        let decoder = decoderRef.current;
        if (!decoder || decoder.state !== "configured") {
          if (latestVideoConfigRef.current) {
            configureMainVideoDecoder(latestVideoConfigRef.current);
            decoder = decoderRef.current;
          }
          if (!decoder || decoder.state !== "configured") {
            requestKeyframe(false);
            return;
          }
        }
        const isKey = (bytes[1] & 1) !== 0;
        if (needsKeyFrameRef.current && !isKey) return;
        if (!isKey && decoder.decodeQueueSize > 16) {
          needsKeyFrameRef.current = true;
          requestKeyframe(false);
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
          requestKeyframe(true);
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
    [
      configureMainVideoDecoder,
      drainMainDrawQueue,
      ensureContext,
      markHasFrame,
      requestKeyframe,
      updateResolution,
    ],
  );

  const closeWsTransports = useCallback(() => {
    wsActiveRef.current = false;
    if (workerRef.current) {
      try {
        workerRef.current.postMessage({ type: "close" });
        workerRef.current.terminate();
      } catch {
        // Ignore
      }
      workerRef.current = null;
    }
    if (mainWsRef.current) {
      try {
        mainWsRef.current.onopen = null;
        mainWsRef.current.onmessage = null;
        mainWsRef.current.onerror = null;
        mainWsRef.current.onclose = null;
        mainWsRef.current.close();
      } catch {
        // Ignore
      }
      mainWsRef.current = null;
    }
  }, []);

  const connectMainThreadWs = useCallback(
    (wsUrl: string) => {
      if (mainWsRef.current || exitedRef.current) return;
      try {
        const sock = new WebSocket(wsUrl);
        sock.binaryType = "arraybuffer";
        mainWsRef.current = sock;

        sock.onopen = () => {
          wsActiveRef.current = true;
          if (!visibleRef.current) {
            sendMainWsPauseState(true);
          }
        };
        sock.onmessage = (ev: MessageEvent) => {
          if (exitedRef.current) return;
          if (ev.data instanceof ArrayBuffer) {
            applyMainBinaryFrame(new Uint8Array(ev.data));
          } else if (ev.data instanceof Blob) {
            void ev.data
              .arrayBuffer()
              .then((buf) => {
                if (!exitedRef.current) applyMainBinaryFrame(new Uint8Array(buf));
              })
              .catch(() => {});
          }
        };
        sock.onclose = () => {
          if (mainWsRef.current === sock) {
            mainWsRef.current = null;
            wsActiveRef.current = false;
          }
        };
        sock.onerror = () => {
          // Stay cleanly connected via fallback channel if loopback WS is unavailable
        };
      } catch {
        mainWsRef.current = null;
      }
    },
    [applyMainBinaryFrame, sendMainWsPauseState],
  );

  // When Worker requests fallback to main-thread WS after OffscreenCanvas transfer,
  // React remounts a fresh <canvas key={canvasKey}> and this effect attaches main-thread WS.
  useEffect(() => {
    const pendingUrl = pendingFallbackMainWsUrlRef.current;
    if (!pendingUrl || exited) return;
    pendingFallbackMainWsUrlRef.current = null;
    ctxRef.current = null;
    canvasTransferredRef.current = false;
    const canvas = canvasRef.current;
    if (canvas) {
      canvas.width = sizeRef.current.width;
      canvas.height = sizeRef.current.height;
    }
    connectMainThreadWs(pendingUrl);
  }, [canvasKey, connectMainThreadWs, exited]);

  const connectLoopbackWs = useCallback(
    (wsUrl: string) => {
      if (!wsUrl.startsWith("ws://127.0.0.1:")) return;
      if (wsUrlRef.current === wsUrl) return;
      wsUrlRef.current = wsUrl;

      const canvas = canvasRef.current;
      const canUseWorker =
        typeof Worker !== "undefined" &&
        typeof OffscreenCanvas !== "undefined" &&
        canvas !== null &&
        typeof canvas.transferControlToOffscreen === "function" &&
        !ctxRef.current &&
        !canvasTransferredRef.current;

      if (canUseWorker && canvas) {
        try {
          const worker = new Worker(
            new URL("../workers/desktopDecoder.worker.ts", import.meta.url),
            { type: "module" },
          );
          const offscreen = canvas.transferControlToOffscreen();
          canvasTransferredRef.current = true;
          workerRef.current = worker;

          worker.onmessage = (ev: MessageEvent<WorkerOutboundMessage>) => {
            const msg = ev.data;
            if (!msg) return;
            if (msg.type === "ws_connected") {
              wsActiveRef.current = true;
              return;
            }
            if (msg.type === "has_frame") {
              markHasFrame();
              return;
            }
            if (msg.type === "resolution") {
              updateResolution(msg.width, msg.height);
              return;
            }
            if (msg.type === "clipboard") {
              void navigator.clipboard?.writeText(msg.text).catch(() => {});
              onRemoteClipboardRef.current?.(msg.text);
              return;
            }
            if (msg.type === "status") {
              setStatusNotice(msg.text || null);
              return;
            }
            if (msg.type === "request_keyframe") {
              requestKeyframe(msg.urgent);
              return;
            }
            if (msg.type === "fallback_main_ws") {
              if (workerRef.current === worker) {
                try {
                  worker.terminate();
                } catch {
                  // Ignore
                }
                workerRef.current = null;
                wsActiveRef.current = false;
                pendingFallbackMainWsUrlRef.current = wsUrl;
                setCanvasKey((k) => k + 1);
              }
            }
          };

          worker.onerror = () => {
            if (workerRef.current === worker) {
              try {
                worker.terminate();
              } catch {
                // Ignore
              }
              workerRef.current = null;
              wsActiveRef.current = false;
              pendingFallbackMainWsUrlRef.current = wsUrl;
              setCanvasKey((k) => k + 1);
            }
          };

          worker.postMessage(
            {
              type: "init",
              wsUrl,
              canvas: offscreen,
              initialWidth: sizeRef.current.width,
              initialHeight: sizeRef.current.height,
              isStream,
              visible: visibleRef.current,
            },
            [offscreen],
          );
          return;
        } catch {
          if (workerRef.current) {
            try {
              workerRef.current.terminate();
            } catch {
              // Ignore
            }
            workerRef.current = null;
          }
          if (canvasTransferredRef.current) {
            pendingFallbackMainWsUrlRef.current = wsUrl;
            setCanvasKey((k) => k + 1);
            return;
          }
        }
      }

      connectMainThreadWs(wsUrl);
    },
    [connectMainThreadWs, isStream, markHasFrame, requestKeyframe, updateResolution],
  );

  const pushFrame = useCallback(
    (bytes: Uint8Array) => {
      if (bytes.byteLength < 1) return;
      const tag = bytes[0];
      if (tag === DESKTOP_FRAME_WS_URL) {
        const wsUrl = textDecoder.decode(bytes.subarray(1)).trim();
        if (wsUrl) {
          connectLoopbackWs(wsUrl);
        }
        return;
      }
      // Once Worker or main-thread loopback WS is live, ignore any trailing Tauri Channel frames
      if (wsActiveRef.current || canvasTransferredRef.current) {
        return;
      }
      applyMainBinaryFrame(bytes);
    },
    [applyMainBinaryFrame, connectLoopbackWs],
  );

  const releaseKeyCode = useCallback(
    async (code: string) => {
      const tracked = pressedKeysRef.current.get(code);
      if (tracked === undefined) return;
      pressedKeysRef.current.delete(code);
      await desktopSendInput(sessionId, {
        type: "key",
        code,
        key: tracked,
        pressed: false,
      }).catch(() => {});
    },
    [sessionId],
  );

  const releaseMetaKeys = useCallback(async () => {
    for (const code of ["MetaLeft", "MetaRight", "OSLeft", "OSRight"]) {
      await releaseKeyCode(code);
    }
  }, [releaseKeyCode]);

  const releaseAllPressedInputs = useCallback(() => {
    if (pressedKeysRef.current.size > 0) {
      const entries = Array.from(pressedKeysRef.current.entries());
      pressedKeysRef.current.clear();
      // Release non-modifiers before modifiers so remote OS never sees stray shifted/meta combos
      const normals = entries.filter(([code]) => !MODIFIER_CODES.has(code));
      const mods = entries.filter(([code]) => MODIFIER_CODES.has(code));
      for (const [code, key] of [...normals, ...mods]) {
        void desktopSendInput(sessionId, {
          type: "key",
          code,
          key,
          pressed: false,
        }).catch(() => {});
      }
    }
    if (pressedButtonsRef.current.size > 0) {
      const buttons = Array.from(pressedButtonsRef.current.values());
      pressedButtonsRef.current.clear();
      const pos = lastPointerPosRef.current;
      for (const button of buttons) {
        void desktopSendInput(sessionId, {
          type: "mouse_button",
          x: pos.x,
          y: pos.y,
          button,
          pressed: false,
        }).catch(() => {});
      }
    }
  }, [sessionId]);

  const focusInputTarget = useCallback(() => {
    if (!viewOnlyRef.current && !exitedRef.current && imeInputRef.current) {
      imeInputRef.current.focus({ preventScroll: true });
    } else {
      canvasRef.current?.focus({ preventScroll: true });
    }
  }, []);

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
    if (canvas && !canvasTransferredRef.current && canvas.width !== sizeRef.current.width) {
      canvas.width = sizeRef.current.width;
      canvas.height = sizeRef.current.height;
    }
    const ctrl: RemoteDesktopController = {
      pushFrame,
      focus: focusInputTarget,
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
  }, [
    exited,
    focusInputTarget,
    pasteClipboardText,
    pushFrame,
    registerController,
    sessionId,
    viewOnly,
  ]);

  // Track devicePixelRatio across display moves so `actual` mode stays crisp 1:1 on Retina displays
  useEffect(() => {
    const syncDpr = () => {
      const next =
        typeof window !== "undefined" && window.devicePixelRatio > 0 ? window.devicePixelRatio : 1;
      setDevicePixelRatio((prev) => (prev === next ? prev : next));
    };
    window.addEventListener("resize", syncDpr);
    let mql: MediaQueryList | null = null;
    if (typeof window !== "undefined" && typeof window.matchMedia === "function") {
      mql = window.matchMedia(`(resolution: ${devicePixelRatio}dppx)`);
      mql.addEventListener?.("change", syncDpr);
    }
    return () => {
      window.removeEventListener("resize", syncDpr);
      mql?.removeEventListener?.("change", syncDpr);
    };
  }, [devicePixelRatio]);

  // Notify Worker / main-thread decoder of visibility changes & release stuck keys on hide/viewOnly/exit
  useEffect(() => {
    const wasVisible = prevEffectiveVisibleRef.current;
    prevEffectiveVisibleRef.current = effectiveVisible;

    if (workerRef.current) {
      try {
        workerRef.current.postMessage({ type: "visibility", visible: effectiveVisible });
      } catch {
        // Ignore
      }
    } else if (!canvasTransferredRef.current) {
      if (!effectiveVisible) {
        cancelMainPendingVideoFrame();
        drawQueueRef.current.length = 0;
        needsKeyFrameRef.current = true;
        if (wasVisible) {
          sendMainWsPauseState(true);
        }
      } else if (!wasVisible && !exited) {
        if (latestVideoConfigRef.current) {
          configureMainVideoDecoder(latestVideoConfigRef.current);
        }
        sendMainWsPauseState(false);
        if (
          droppedWhileHiddenRef.current ||
          latestVideoConfigRef.current !== null ||
          hasFrameRef.current
        ) {
          droppedWhileHiddenRef.current = false;
          needsKeyFrameRef.current = true;
          requestKeyframe(true);
        }
      }
    }

    if (!effectiveVisible || exited || viewOnly) {
      releaseAllPressedInputs();
    }
    if (exited) {
      closeWsTransports();
    }
  }, [
    cancelMainPendingVideoFrame,
    closeWsTransports,
    configureMainVideoDecoder,
    effectiveVisible,
    exited,
    releaseAllPressedInputs,
    requestKeyframe,
    sendMainWsPauseState,
    viewOnly,
  ]);

  // Flush stuck keys/modifiers if window loses focus or tab becomes hidden
  useEffect(() => {
    const onWindowBlur = () => {
      releaseAllPressedInputs();
    };
    const onVisibilityChange = () => {
      const hidden = Boolean(document.hidden);
      setDocumentHidden(hidden);
      if (hidden) {
        releaseAllPressedInputs();
      }
    };
    window.addEventListener("blur", onWindowBlur);
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => {
      window.removeEventListener("blur", onWindowBlur);
      document.removeEventListener("visibilitychange", onVisibilityChange);
    };
  }, [releaseAllPressedInputs]);

  // Dynamic remote desktop resize in fit mode (debounced to avoid resize storms)
  useEffect(() => {
    if (!effectiveVisible || scaleMode !== "fit" || exited) return;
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
  }, [effectiveVisible, exited, isStream, scaleMode, sessionId]);

  useEffect(() => {
    return () => {
      releaseAllPressedInputs();
      closeWsTransports();
      cancelMainPendingVideoFrame();
      drawQueueRef.current.length = 0;
      if (moveTimerRef.current !== null) {
        window.clearTimeout(moveTimerRef.current);
        moveTimerRef.current = null;
      }
      if (urgentKfTimerRef.current !== null) {
        window.clearTimeout(urgentKfTimerRef.current);
        urgentKfTimerRef.current = null;
      }
      if (decoderRef.current && decoderRef.current.state !== "closed") {
        try {
          decoderRef.current.close();
        } catch {
          // Ignore
        }
      }
      decoderRef.current = null;
      latestVideoConfigRef.current = null;
    };
  }, [cancelMainPendingVideoFrame, closeWsTransports, releaseAllPressedInputs]);

  const toRemoteCoords = useCallback((clientX: number, clientY: number): { x: number; y: number } => {
    const canvas = canvasRef.current;
    if (!canvas) return { x: 0, y: 0 };
    const rect = canvas.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return { x: 0, y: 0 };
    const logicalW = sizeRef.current.width || canvas.width || 1;
    const logicalH = sizeRef.current.height || canvas.height || 1;
    const x = Math.round(((clientX - rect.left) / rect.width) * logicalW);
    const y = Math.round(((clientY - rect.top) / rect.height) * logicalH);
    const clamped = {
      x: Math.max(0, Math.min(logicalW - 1, x)),
      y: Math.max(0, Math.min(logicalH - 1, y)),
    };
    lastPointerPosRef.current = clamped;
    return clamped;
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
    focusInputTarget();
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
    pressedButtonsRef.current.add(e.button);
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
    pressedButtonsRef.current.delete(e.button);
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

  const handleInputBlur = (e: React.FocusEvent<HTMLElement>) => {
    const next = e.relatedTarget as Node | null;
    if (next && (next === canvasRef.current || next === imeInputRef.current)) {
      return;
    }
    releaseAllPressedInputs();
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLElement>) => {
    if (viewOnly || exited) return;
    if (e.nativeEvent.isComposing || composingRef.current || e.key === "Process") {
      return;
    }
    const lower = e.key.toLowerCase();
    // Preserve core Bastion macOS window shortcuts & immediately release held Meta remotely
    if (e.metaKey && !e.ctrlKey && !e.altKey) {
      if (lower === "k" || lower === "," || lower === "w" || lower === "t") {
        void releaseMetaKeys();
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
          void (async () => {
            if (isRdp) {
              // Release Windows/Meta key before RDP synthesizes Ctrl+V to prevent Win+Ctrl+V / Start Menu
              await releaseMetaKeys();
            }
            await pasteClipboardText();
          })();
        }
        return;
      }
      if (isRdp && lower === "c") {
        e.preventDefault();
        e.stopPropagation();
        void (async () => {
          await releaseMetaKeys();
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
    e.preventDefault();
    e.stopPropagation();

    // Non-ASCII single characters without modifiers (e.g. direct IME commit) use Unicode path
    if (e.key.length === 1 && e.key.charCodeAt(0) > 127 && !e.ctrlKey && !e.altKey && !e.metaKey) {
      void desktopSendInput(sessionId, { type: "unicode_text", text: e.key }).catch(() => {});
      return;
    }

    if (e.code) {
      pressedKeysRef.current.set(e.code, e.key);
    }
    void desktopSendInput(sessionId, {
      type: "key",
      code: e.code,
      key: e.key,
      pressed: true,
    }).catch(() => {});
  };

  const handleKeyUp = (e: React.KeyboardEvent<HTMLElement>) => {
    if (viewOnly || exited) return;
    if (e.nativeEvent.isComposing || composingRef.current || e.key === "Process") {
      return;
    }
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
    e.preventDefault();
    e.stopPropagation();

    // Always match physical KeyDown with KeyUp (including macOS Option+<key> non-ASCII chars)
    const trackedKey = e.code ? pressedKeysRef.current.get(e.code) : undefined;
    if (trackedKey !== undefined) {
      pressedKeysRef.current.delete(e.code);
      void desktopSendInput(sessionId, {
        type: "key",
        code: e.code,
        key: trackedKey,
        pressed: false,
      }).catch(() => {});
      return;
    }

    // Only skip non-ASCII KeyUp when no modifiers are held (matching handleKeyDown unicode_text path)
    if (e.key.length === 1 && e.key.charCodeAt(0) > 127 && !e.ctrlKey && !e.altKey && !e.metaKey) {
      return;
    }

    void desktopSendInput(sessionId, {
      type: "key",
      code: e.code,
      key: e.key,
      pressed: false,
    }).catch(() => {});
  };

  const handleCompositionStart = () => {
    composingRef.current = true;
  };

  const handleCompositionEnd = (e: React.CompositionEvent<HTMLInputElement>) => {
    composingRef.current = false;
    const text = e.data || e.currentTarget.value;
    e.currentTarget.value = "";
    if (!viewOnly && !exited && text) {
      void desktopSendInput(sessionId, { type: "unicode_text", text }).catch(() => {});
    }
  };

  const handleImeInput = (e: React.FormEvent<HTMLInputElement>) => {
    if (!composingRef.current) {
      e.currentTarget.value = "";
    }
  };

  const dpr = devicePixelRatio > 0 ? devicePixelRatio : 1;
  const canvasStyle: React.CSSProperties = {};
  if (scaleMode === "actual") {
    canvasStyle.width = `${Math.max(1, Math.round(frameSize.width / dpr))}px`;
    canvasStyle.height = `${Math.max(1, Math.round(frameSize.height / dpr))}px`;
  }
  if (isRdp && !viewOnly && !exited) {
    canvasStyle.cursor = "none";
  }

  return (
    <div
      ref={viewportRef}
      className={`desktop-viewport is-${scaleMode}${viewOnly ? " is-view-only" : ""}`}
      data-testid={`desktop-viewport-${sessionId}`}
      onClick={() => {
        focusInputTarget();
        onFocus?.();
      }}
    >
      <input
        ref={imeInputRef}
        type="text"
        tabIndex={-1}
        aria-hidden="true"
        autoComplete="off"
        autoCorrect="off"
        autoCapitalize="off"
        spellCheck={false}
        style={{
          position: "absolute",
          left: 0,
          top: 0,
          width: 1,
          height: 1,
          opacity: 0,
          pointerEvents: "none",
          border: 0,
          padding: 0,
          margin: 0,
          outline: "none",
        }}
        onKeyDown={handleKeyDown}
        onKeyUp={handleKeyUp}
        onCompositionStart={handleCompositionStart}
        onCompositionEnd={handleCompositionEnd}
        onInput={handleImeInput}
        onBlur={handleInputBlur}
      />

      <canvas
        key={canvasKey}
        ref={canvasRef}
        tabIndex={0}
        className={`desktop-canvas is-${scaleMode}`}
        style={canvasStyle}
        data-testid={`desktop-canvas-${sessionId}`}
        onPointerMove={handlePointerMove}
        onPointerDown={handlePointerDown}
        onPointerUp={handlePointerUp}
        onWheel={handleWheel}
        onKeyDown={handleKeyDown}
        onKeyUp={handleKeyUp}
        onBlur={handleInputBlur}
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
