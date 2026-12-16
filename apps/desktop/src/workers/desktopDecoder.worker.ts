const DESKTOP_FRAME_RESIZE = 0x01;
const DESKTOP_FRAME_RGBA_RECT = 0x02;
const DESKTOP_FRAME_COPY_RECT = 0x03;
const DESKTOP_FRAME_CLIPBOARD = 0x04;
const DESKTOP_FRAME_STATUS = 0x05;
const DESKTOP_FRAME_JPEG_RECT = 0x06;
const DESKTOP_FRAME_H264_CONFIG = 0x07;
const DESKTOP_FRAME_H264_CHUNK = 0x08;
const DESKTOP_FRAME_HEVC_CONFIG = 0x09;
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

type WorkerInboundMessage =
  | {
      type: "init";
      wsUrl: string;
      canvas: OffscreenCanvas;
      initialWidth: number;
      initialHeight: number;
      isStream: boolean;
      visible: boolean;
    }
  | { type: "visibility"; visible: boolean }
  | { type: "close" };

type WorkerOutboundMessage =
  | { type: "ws_connected" }
  | { type: "has_frame" }
  | { type: "resolution"; width: number; height: number }
  | { type: "clipboard"; text: string }
  | { type: "status"; text: string }
  | { type: "request_keyframe"; urgent: boolean }
  | { type: "fallback_main_ws"; reason?: string };

interface MinimalWorkerScope {
  onmessage: ((ev: MessageEvent<WorkerInboundMessage>) => void) | null;
  postMessage: (msg: WorkerOutboundMessage) => void;
  requestAnimationFrame?: (cb: (time: number) => void) => number;
  cancelAnimationFrame?: (id: number) => void;
  setTimeout: typeof setTimeout;
  clearTimeout: typeof clearTimeout;
}

const workerScope = self as unknown as MinimalWorkerScope;
const textDecoder = new TextDecoder();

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

let canvas: OffscreenCanvas | null = null;
let ctx: OffscreenCanvasRenderingContext2D | null = null;
let ws: WebSocket | null = null;
let decoder: VideoDecoder | null = null;
let lastAvccKey = "";
let latestVideoConfig: CachedVideoConfig | null = null;
let needsKeyFrame = true;
let isVisible = true;
let droppedWhileHidden = false;
let hasNotifiedFrame = false;
let closed = false;
let wsOpenedOnce = false;

let pendingVideoFrame: VideoFrame | null = null;
let pendingPaintId: number | null = null;
let pendingPaintUsesRaf = false;

let lastDebouncedKfAt = 0;
let lastUrgentKfAt = 0;
let urgentKfStreak = 0;
let urgentKfTimer: ReturnType<typeof setTimeout> | null = null;

// Ordered pixel draw queue: zero overhead when no JPEG tile is in flight,
// strict FIFO ordering whenever async createImageBitmap decodes are active.
const drawQueue: Array<() => void | Promise<void>> = [];
let drainingDrawQueue = false;

function notifyHasFrame(): void {
  if (!hasNotifiedFrame) {
    hasNotifiedFrame = true;
    workerScope.postMessage({ type: "has_frame" });
  }
}

function notifyResolution(width: number, height: number): void {
  workerScope.postMessage({ type: "resolution", width, height });
}

function requestKeyframe(urgent: boolean): void {
  if (closed) return;
  const now = performance.now();
  if (!urgent) {
    if (now - lastDebouncedKfAt < 2000) return;
    lastDebouncedKfAt = now;
    workerScope.postMessage({ type: "request_keyframe", urgent: false });
    return;
  }

  // Urgent VideoDecoder error recovery bypasses the 2s queue debounce with short exponential backoff
  const minGap = urgentKfStreak === 0 ? 0 : Math.min(1000, 200 * (1 << Math.min(urgentKfStreak - 1, 3)));
  const elapsed = now - lastUrgentKfAt;
  if (elapsed >= minGap) {
    lastUrgentKfAt = now;
    urgentKfStreak = Math.min(urgentKfStreak + 1, 5);
    workerScope.postMessage({ type: "request_keyframe", urgent: true });
  } else if (urgentKfTimer === null) {
    const delay = Math.max(10, Math.ceil(minGap - elapsed));
    urgentKfTimer = workerScope.setTimeout(() => {
      urgentKfTimer = null;
      if (closed) return;
      lastUrgentKfAt = performance.now();
      urgentKfStreak = Math.min(urgentKfStreak + 1, 5);
      workerScope.postMessage({ type: "request_keyframe", urgent: true });
    }, delay);
  }
}

function sendFrameAck(tsUs: number): void {
  if (!ws || ws.readyState !== WebSocket.OPEN) return;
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
    ws.send(buf);
  } catch {
    // Ignore close races
  }
}

function sendPauseState(paused: boolean): void {
  if (!ws || ws.readyState !== WebSocket.OPEN) return;
  try {
    ws.send(new Uint8Array([WS_CLIENT_PAUSE_TAG, paused ? 1 : 0]));
  } catch {
    // Ignore close races
  }
}

function configureVideoDecoder(cfg: CachedVideoConfig): void {
  if (typeof VideoDecoder === "undefined") {
    workerScope.postMessage({ type: "fallback_main_ws", reason: "worker_no_webcodecs" });
    return;
  }
  if (decoder && decoder.state === "configured" && lastAvccKey === cfg.avccKey) {
    return;
  }
  try {
    if (decoder && decoder.state !== "closed") {
      decoder.close();
    }
  } catch {
    // Ignore close errors
  }
  const nextDecoder = new VideoDecoder({
    output: (frame) => {
      scheduleVideoFramePaint(frame);
    },
    error: () => {
      decoder = null;
      lastAvccKey = "";
      needsKeyFrame = true;
      if (isVisible) {
        requestKeyframe(true);
      }
    },
  });
  try {
    nextDecoder.configure({
      codec: cfg.codec,
      description: cfg.desc,
      codedWidth: cfg.width || undefined,
      codedHeight: cfg.height || undefined,
      optimizeForLatency: true,
      hardwareAcceleration: "prefer-hardware",
    });
    decoder = nextDecoder;
    lastAvccKey = cfg.avccKey;
    needsKeyFrame = true;
  } catch {
    try {
      if (nextDecoder.state !== "closed") nextDecoder.close();
    } catch {
      // Ignore
    }
    decoder = null;
    lastAvccKey = "";
    workerScope.postMessage({
      type: "status",
      text: `初始化 ${cfg.isHevc ? "HEVC" : "H.264"} 硬件解码器失败`,
    });
  }
}

function cancelScheduledPaint(): void {
  if (pendingPaintId !== null) {
    if (pendingPaintUsesRaf && typeof workerScope.cancelAnimationFrame === "function") {
      workerScope.cancelAnimationFrame(pendingPaintId);
    } else {
      workerScope.clearTimeout(pendingPaintId);
    }
    pendingPaintId = null;
  }
  if (pendingVideoFrame) {
    pendingVideoFrame.close();
    pendingVideoFrame = null;
  }
}

function scheduleVideoFramePaint(frame: VideoFrame): void {
  // Acknowledge real post-decode completion immediately over loopback WS
  sendFrameAck(frame.timestamp);
  urgentKfStreak = 0;

  if (!isVisible || closed || !canvas || !ctx) {
    frame.close();
    return;
  }

  // 1-slot rAF coalescing: immediately close any superseded frame to prevent IOSurface/GPU leaks
  if (pendingVideoFrame) {
    pendingVideoFrame.close();
  }
  pendingVideoFrame = frame;

  if (pendingPaintId === null) {
    const paint = () => {
      pendingPaintId = null;
      const f = pendingVideoFrame;
      pendingVideoFrame = null;
      if (!f) return;
      try {
        if (closed || !canvas || !ctx) return;
        const fw = f.displayWidth || f.codedWidth || canvas.width;
        const fh = f.displayHeight || f.codedHeight || canvas.height;
        if (fw > 0 && fh > 0 && (canvas.width !== fw || canvas.height !== fh)) {
          canvas.width = fw;
          canvas.height = fh;
          notifyResolution(fw, fh);
        }
        ctx.drawImage(f, 0, 0, canvas.width, canvas.height);
        notifyHasFrame();
      } finally {
        f.close();
      }
    };

    if (typeof workerScope.requestAnimationFrame === "function") {
      pendingPaintUsesRaf = true;
      pendingPaintId = workerScope.requestAnimationFrame(paint);
    } else {
      pendingPaintUsesRaf = false;
      pendingPaintId = workerScope.setTimeout(paint, 0) as unknown as number;
    }
  }
}

function drainDrawQueue(): void {
  if (drainingDrawQueue) return;
  drainingDrawQueue = true;
  void (async () => {
    try {
      while (drawQueue.length > 0 && !closed) {
        const step = drawQueue.shift();
        if (!step) continue;
        try {
          await step();
        } catch {
          // Ignore single-tile decode errors
        }
      }
    } finally {
      drainingDrawQueue = false;
      if (drawQueue.length > 0 && !closed) {
        drainDrawQueue();
      }
    }
  })();
}

function enqueueOrRunDraw(syncWork: () => void, deferredWork?: () => void): void {
  if (!drainingDrawQueue && drawQueue.length === 0) {
    syncWork();
    return;
  }
  drawQueue.push(deferredWork ?? syncWork);
  drainDrawQueue();
}

function applyResize(w: number, h: number): void {
  if (!canvas || w === 0 || h === 0) return;
  if (canvas.width !== w || canvas.height !== h) {
    canvas.width = w;
    canvas.height = h;
  }
  notifyResolution(w, h);
}

function applyRgbaRect(
  x: number,
  y: number,
  w: number,
  h: number,
  pixels: Uint8ClampedArray<ArrayBuffer>,
): void {
  if (!canvas || !ctx) return;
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
    notifyResolution(nextW, nextH);
  }
  const imgData = new ImageData(pixels, w, h);
  ctx.putImageData(imgData, x, y);
  notifyHasFrame();
}

function applyCopyRect(
  srcX: number,
  srcY: number,
  dstX: number,
  dstY: number,
  w: number,
  h: number,
): void {
  if (!canvas || !ctx || w === 0 || h === 0) return;
  ctx.drawImage(canvas, srcX, srcY, w, h, dstX, dstY, w, h);
  notifyHasFrame();
}

function handleBinaryFrame(bytes: Uint8Array): void {
  if (closed || bytes.byteLength < 1) return;
  const tag = bytes[0];
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  if (tag === DESKTOP_FRAME_RESIZE) {
    if (bytes.byteLength < 5) return;
    const w = dv.getUint16(1, true);
    const h = dv.getUint16(3, true);
    enqueueOrRunDraw(() => applyResize(w, h));
    return;
  }

  if (tag === DESKTOP_FRAME_RGBA_RECT) {
    if (!isVisible) {
      droppedWhileHidden = true;
      return;
    }
    if (bytes.byteLength < 9) return;
    const x = dv.getUint16(1, true);
    const y = dv.getUint16(3, true);
    const w = dv.getUint16(5, true);
    const h = dv.getUint16(7, true);
    const expected = w * h * 4;
    if (w === 0 || h === 0 || bytes.byteLength < 9 + expected) return;

    if (!drainingDrawQueue && drawQueue.length === 0) {
      applyRgbaRect(x, y, w, h, makeRgbaView(bytes, 9, expected));
    } else {
      const copied = new Uint8ClampedArray(expected);
      copied.set(bytes.subarray(9, 9 + expected));
      drawQueue.push(() => applyRgbaRect(x, y, w, h, copied));
      drainDrawQueue();
    }
    return;
  }

  if (tag === DESKTOP_FRAME_COPY_RECT) {
    if (!isVisible) {
      droppedWhileHidden = true;
      return;
    }
    if (bytes.byteLength < 13) return;
    const srcX = dv.getUint16(1, true);
    const srcY = dv.getUint16(3, true);
    const dstX = dv.getUint16(5, true);
    const dstY = dv.getUint16(7, true);
    const w = dv.getUint16(9, true);
    const h = dv.getUint16(11, true);
    enqueueOrRunDraw(() => applyCopyRect(srcX, srcY, dstX, dstY, w, h));
    return;
  }

  if (tag === DESKTOP_FRAME_JPEG_RECT) {
    if (!isVisible) {
      droppedWhileHidden = true;
      return;
    }
    if (bytes.byteLength < 10 || typeof createImageBitmap !== "function") return;
    const x = dv.getUint16(1, true);
    const y = dv.getUint16(3, true);
    const w = dv.getUint16(5, true);
    const h = dv.getUint16(7, true);
    const blob = new Blob([bytes.slice(9)], { type: "image/jpeg" });
    // Decode JPEG off-thread immediately while preserving strict draw order against RGBA/CopyRect
    const bmpPromise = createImageBitmap(blob);
    drawQueue.push(async () => {
      const bmp = await bmpPromise;
      try {
        if (closed || !ctx || !isVisible) return;
        ctx.drawImage(bmp, x, y, w || bmp.width, h || bmp.height);
        notifyHasFrame();
      } finally {
        bmp.close();
      }
    });
    drainDrawQueue();
    return;
  }

  if (tag === DESKTOP_FRAME_H264_CONFIG || tag === DESKTOP_FRAME_HEVC_CONFIG) {
    if (bytes.byteLength <= 5) return;
    const isHevc = tag === DESKTOP_FRAME_HEVC_CONFIG;
    const w = dv.getUint16(1, true);
    const h = dv.getUint16(3, true);
    const desc = bytes.slice(5);
    if (canvas && w > 0 && h > 0 && (canvas.width !== w || canvas.height !== h)) {
      canvas.width = w;
      canvas.height = h;
      notifyResolution(w, h);
    }
    const codec = isHevc ? buildHevcCodecString(desc) : buildAvcCodecString(desc);
    const avccKey = `${isHevc ? "hevc" : "h264"}:${w}x${h}:${codec}:${bytesToHex(desc)}`;
    const cfg: CachedVideoConfig = { isHevc, width: w, height: h, desc, codec, avccKey };
    latestVideoConfig = cfg;
    if (!isVisible) {
      // Keep latest config cached for resume without waking the hardware decoder while hidden
      if (decoder && lastAvccKey !== avccKey) {
        try {
          if (decoder.state !== "closed") decoder.close();
        } catch {
          // Ignore
        }
        decoder = null;
        lastAvccKey = "";
      }
      needsKeyFrame = true;
      droppedWhileHidden = true;
      return;
    }
    configureVideoDecoder(cfg);
    return;
  }

  if (tag === DESKTOP_FRAME_H264_CHUNK) {
    if (bytes.byteLength <= 10 || typeof EncodedVideoChunk === "undefined") return;
    if (!isVisible) {
      // Drop chunks cleanly while tab is hidden so VideoDecoder burns ~0% GPU/CPU
      needsKeyFrame = true;
      droppedWhileHidden = true;
      return;
    }
    if (!decoder || decoder.state !== "configured") {
      if (latestVideoConfig) {
        configureVideoDecoder(latestVideoConfig);
      }
      if (!decoder || decoder.state !== "configured") {
        requestKeyframe(false);
        return;
      }
    }
    const isKey = (bytes[1] & 1) !== 0;
    if (needsKeyFrame && !isKey) return;
    if (!isKey && decoder.decodeQueueSize > 16) {
      needsKeyFrame = true;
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
      if (isKey) needsKeyFrame = false;
    } catch {
      needsKeyFrame = true;
      requestKeyframe(true);
    }
    return;
  }

  if (tag === DESKTOP_FRAME_CLIPBOARD) {
    const text = textDecoder.decode(bytes.subarray(1));
    if (text) {
      workerScope.postMessage({ type: "clipboard", text });
    }
    return;
  }

  if (tag === DESKTOP_FRAME_STATUS) {
    const text = textDecoder.decode(bytes.subarray(1)).trim();
    workerScope.postMessage({ type: "status", text });
  }
}

function cleanup(): void {
  closed = true;
  if (urgentKfTimer !== null) {
    workerScope.clearTimeout(urgentKfTimer);
    urgentKfTimer = null;
  }
  cancelScheduledPaint();
  drawQueue.length = 0;
  if (ws) {
    try {
      ws.onopen = null;
      ws.onmessage = null;
      ws.onerror = null;
      ws.onclose = null;
      ws.close();
    } catch {
      // Ignore
    }
    ws = null;
  }
  if (decoder && decoder.state !== "closed") {
    try {
      decoder.close();
    } catch {
      // Ignore
    }
  }
  decoder = null;
  lastAvccKey = "";
  latestVideoConfig = null;
  droppedWhileHidden = false;
}

workerScope.onmessage = (ev: MessageEvent<WorkerInboundMessage>) => {
  const msg = ev.data;
  if (!msg) return;

  if (msg.type === "close") {
    cleanup();
    return;
  }

  if (msg.type === "visibility") {
    const wasVisible = isVisible;
    isVisible = msg.visible;
    if (!isVisible) {
      cancelScheduledPaint();
      drawQueue.length = 0;
      needsKeyFrame = true;
      if (wasVisible) {
        sendPauseState(true);
      }
    } else if (!wasVisible) {
      if (latestVideoConfig) {
        configureVideoDecoder(latestVideoConfig);
      }
      sendPauseState(false);
      if (droppedWhileHidden || latestVideoConfig !== null || hasNotifiedFrame) {
        droppedWhileHidden = false;
        needsKeyFrame = true;
        requestKeyframe(true);
      }
    }
    return;
  }

  if (msg.type === "init") {
    closed = false;
    isVisible = msg.visible;
    canvas = msg.canvas;
    canvas.width = Math.max(1, msg.initialWidth);
    canvas.height = Math.max(1, msg.initialHeight);

    if (msg.isStream && (typeof VideoDecoder === "undefined" || typeof EncodedVideoChunk === "undefined")) {
      workerScope.postMessage({ type: "fallback_main_ws", reason: "worker_no_webcodecs" });
      return;
    }

    ctx = canvas.getContext("2d", { alpha: false });
    if (!ctx) {
      workerScope.postMessage({ type: "fallback_main_ws", reason: "worker_no_2d_context" });
      return;
    }

    try {
      const sock = new WebSocket(msg.wsUrl);
      sock.binaryType = "arraybuffer";
      ws = sock;

      sock.onopen = () => {
        if (closed) {
          sock.close();
          return;
        }
        wsOpenedOnce = true;
        workerScope.postMessage({ type: "ws_connected" });
        if (!isVisible) {
          sendPauseState(true);
        }
      };

      sock.onmessage = (wsEv: MessageEvent) => {
        if (closed) return;
        if (wsEv.data instanceof ArrayBuffer) {
          handleBinaryFrame(new Uint8Array(wsEv.data));
        } else if (wsEv.data instanceof Blob) {
          void wsEv.data
            .arrayBuffer()
            .then((buf) => {
              if (!closed) handleBinaryFrame(new Uint8Array(buf));
            })
            .catch(() => {});
        }
      };

      sock.onerror = () => {
        if (!wsOpenedOnce && !closed) {
          cleanup();
          workerScope.postMessage({ type: "fallback_main_ws", reason: "worker_ws_error" });
        }
      };

      sock.onclose = () => {
        if (!wsOpenedOnce && !closed) {
          cleanup();
          workerScope.postMessage({ type: "fallback_main_ws", reason: "worker_ws_closed_early" });
        }
      };
    } catch {
      cleanup();
      workerScope.postMessage({ type: "fallback_main_ws", reason: "worker_ws_throw" });
    }
  }
};
