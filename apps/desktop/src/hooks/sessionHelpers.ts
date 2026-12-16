import {
  DESKTOP_FRAME_H264_CONFIG,
  DESKTOP_FRAME_HEVC_CONFIG,
  DESKTOP_FRAME_RESIZE,
  DESKTOP_FRAME_STATUS,
  DESKTOP_FRAME_WS_URL,
  type BastionSettings,
  type ConnectPhase,
  type ConnectRequest,
  type DesktopConnectRequest,
  type HostProfile,
  type PeerConnectRequest,
  type SessionSummary,
  type StructuredIpcError,
} from "../types";

export type RightTool = "none" | "sftp" | "tunnels" | "snippets";

export type PendingConnectFlow =
  | {
      kind: "ssh";
      req: ConnectRequest;
      hostKey?: string;
      pendingId?: string;
      openTool?: "sftp";
      replaceSessionId?: string;
      error: StructuredIpcError;
    }
  | {
      kind: "desktop";
      req: DesktopConnectRequest;
      hostKey?: string;
      pendingId?: string;
      replaceSessionId?: string;
      error: StructuredIpcError;
    };

export interface PendingConnection {
  id: string;
  hostKey: string;
  protocol: "ssh" | "rdp" | "vnc" | "stream";
  label: string;
  username: string;
  hostname: string;
  port: number;
  proxyJump?: string | null;
  startedAt: number;
  req?: ConnectRequest;
  desktopReq?: DesktopConnectRequest;
  peerReq?: PeerConnectRequest;
  openTool?: "sftp";
  status: "connecting" | "error";
  phase: ConnectPhase;
  phaseDetail?: string | null;
  errorMessage?: string;
}

export interface ReconnectState {
  attempt: number;
  maxAttempts: number;
  secondsLeft: number;
  retrying: boolean;
  exhausted: boolean;
}

export interface DesktopLaunchContext {
  sourceLabel: string;
  sourceHostname: string;
  sourceUsername: string;
  tunnelJumpName: string;
  tunnelSessionId?: string | null;
  defaultProtocol?: "rdp" | "vnc" | "stream";
  detectedProtocol?: "rdp" | "vnc" | "stream" | null;
  detectedPort?: number | null;
  desktopEnvAvailable?: boolean;
}

export interface PeerPasswordPromptState {
  deviceId: string;
  deviceName: string;
  pubkeyB64?: string | null;
  lanAddrs: string[];
  pendingId?: string;
  errorMessage?: string | null;
}

export const EMPTY_HOSTS: HostProfile[] = [];

export const RECONNECT_BACKOFF_SECS = [2, 4, 8, 15, 30] as const;

export const DEFAULT_SETTINGS: BastionSettings = {
  theme: "dark",
  terminal_theme: "tokyo-night",
  terminal_font_size: 14,
  terminal_font_family:
    '"JetBrainsMono Nerd Font Mono", "JetBrainsMono Nerd Font", "JetBrains Mono", ui-monospace, "SF Mono", Menlo, monospace',
  terminal_line_height: 1.32,
  cursor_style: "block",
  cursor_blink: false,
  strict_host_key: true,
  default_keepalive_secs: 20,
};

export const IS_MACOS =
  typeof navigator !== "undefined" &&
  /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent);

export function omitKey<T>(prev: Record<string, T>, key: string): Record<string, T> {
  if (!(key in prev)) return prev;
  const next = { ...prev };
  delete next[key];
  return next;
}

export function isDesktopSession(s?: SessionSummary | null): boolean {
  return s?.kind === "rdp" || s?.kind === "vnc" || s?.kind === "stream";
}

export function formatConnectPhase(phase?: ConnectPhase | null, isDesktop = false): string {
  switch (phase) {
    case "resolving":
      return "解析地址";
    case "proxy_jump":
      return "连接跳板机";
    case "tcp_connecting":
      return "建立连接";
    case "handshake":
      return "安全握手";
    case "authenticating":
      return "身份验证";
    case "opening_shell":
      return isDesktop ? "启动桌面" : "启动终端";
    default:
      return "正在连接";
  }
}

export function connectStepsFor(
  hasProxyJump: boolean,
  isDesktop = false,
): Array<{ key: string; label: string }> {
  return [
    { key: "connect", label: hasProxyJump ? "跳板机" : "连接" },
    { key: "handshake", label: "握手" },
    { key: "auth", label: "认证" },
    { key: "shell", label: isDesktop ? "桌面" : "终端" },
  ];
}

export function connectStepIndex(phase?: ConnectPhase | null): number {
  switch (phase) {
    case "resolving":
    case "proxy_jump":
    case "tcp_connecting":
      return 0;
    case "handshake":
      return 1;
    case "authenticating":
      return 2;
    case "opening_shell":
      return 3;
    default:
      return 0;
  }
}

export function isCleanExitReason(reason: string): boolean {
  const r = reason.trim();
  return r === "用户主动断开" || r === "exit 0" || r === "远端 Shell 退出 (code 0)";
}

export function estimateTerminalSize(drawerOpen: boolean): { cols: number; rows: number } {
  const usableW = Math.max(320, window.innerWidth - (drawerOpen ? 364 : 0) - 38);
  const usableH = Math.max(200, window.innerHeight - 126);
  return {
    cols: Math.max(40, Math.min(240, Math.floor(usableW / 8.5))),
    rows: Math.max(12, Math.min(100, Math.floor(usableH / 21.5))),
  };
}

export function loadSavedDrawerWidth(): number {
  try {
    const raw = Number.parseInt(window.localStorage.getItem("bastion.drawerWidth") || "", 10);
    if (!Number.isNaN(raw) && raw >= 280 && raw <= 540) return raw;
  } catch {
    // Ignore storage errors
  }
  return 364;
}

export function metricLevelClass(pct: number): string {
  if (pct >= 90) return " is-crit";
  if (pct >= 75) return " is-warn";
  return "";
}

export function estimateDesktopSize(highDpi = false): { width: number; height: number } {
  const scale = highDpi ? Math.min(window.devicePixelRatio || 1, 2) : 1;
  const maxW = highDpi ? 2560 : 1920;
  const maxH = highDpi ? 1600 : 1200;
  const usableW = Math.max(800, Math.min(maxW, Math.round((window.innerWidth - 24) * scale) & ~1));
  const usableH = Math.max(600, Math.min(maxH, Math.round((window.innerHeight - 96) * scale) & ~1));
  return { width: usableW, height: usableH };
}

export function isControlDesktopFrame(frame: Uint8Array): boolean {
  if (frame.length === 0) return false;
  const type = frame[0];
  return (
    type === DESKTOP_FRAME_RESIZE ||
    type === DESKTOP_FRAME_STATUS ||
    type === DESKTOP_FRAME_H264_CONFIG ||
    type === DESKTOP_FRAME_HEVC_CONFIG ||
    type === DESKTOP_FRAME_WS_URL
  );
}

export function pushBoundedDesktopFrame(queue: Uint8Array[], frame: Uint8Array, maxLen: number) {
  if (queue.length >= maxLen) {
    const dropIdx = queue.findIndex((f) => !isControlDesktopFrame(f));
    if (dropIdx >= 0) {
      queue.splice(dropIdx, 1);
    }
  }
  queue.push(frame);
}

export function inferDefaultDesktopProtocol(
  label: string,
  hostname: string,
  osName?: string | null,
): "rdp" | "vnc" | "stream" {
  if (osName && /darwin|mac/i.test(osName)) return "stream";
  if (
    /(?:^|[-_. ])(mac|macos|macmini|macbook|imac|darwin)(?:$|[-_. 0-9])/i.test(label) ||
    /(?:^|[-_. ])(mac|macos|macmini|macbook|imac|darwin)(?:$|[-_. 0-9])/i.test(hostname)
  ) {
    return "stream";
  }
  return "rdp";
}

export function resolveSessionDotClass(
  s: SessionSummary,
  connectingId: string | null,
  reconnectBySession: Record<string, ReconnectState>,
  exitedIds: Set<string>,
): string {
  if (connectingId === s.session_id) return "tab-dot connecting";
  if (reconnectBySession[s.session_id]) return "tab-dot reconnecting";
  if (exitedIds.has(s.session_id)) return "tab-dot exited";
  if (s.kind === "local") return "tab-dot local";
  if (s.kind === "stream") return "tab-dot stream";
  if (s.kind === "rdp") return "tab-dot rdp";
  if (s.kind === "vnc") return "tab-dot vnc";
  return "tab-dot";
}

export function parseQuickSpec(
  raw: string,
  defaultUser: string,
): {
  protocol: "ssh" | "rdp" | "vnc" | "stream";
  username: string;
  hostname: string;
  port: number;
} {
  let trimmed = raw.trim();
  let protocol: "ssh" | "rdp" | "vnc" | "stream" = "ssh";
  if (/^stream:\/\//i.test(trimmed)) {
    protocol = "stream";
    trimmed = trimmed.slice(9);
  } else if (/^rdp:\/\//i.test(trimmed)) {
    protocol = "rdp";
    trimmed = trimmed.slice(6);
  } else if (/^vnc:\/\//i.test(trimmed)) {
    protocol = "vnc";
    trimmed = trimmed.slice(6);
  } else if (/^ssh:\/\//i.test(trimmed)) {
    protocol = "ssh";
    trimmed = trimmed.slice(6);
  }
  trimmed = trimmed.replace(/\/+$/, "");
  const defaultPort = protocol === "rdp" ? 3389 : protocol === "vnc" ? 5900 : 22;
  const atIdx = trimmed.indexOf("@");
  const username =
    atIdx > 0
      ? trimmed.slice(0, atIdx)
      : protocol === "rdp"
        ? "Administrator"
        : protocol === "vnc"
          ? ""
          : defaultUser;
  const hostPort = atIdx > 0 ? trimmed.slice(atIdx + 1) : trimmed;
  if (hostPort.startsWith("[")) {
    const closeBracket = hostPort.indexOf("]");
    if (closeBracket > 1) {
      const ipv6Host = hostPort.slice(1, closeBracket);
      const rest = hostPort.slice(closeBracket + 1);
      if (rest.startsWith(":")) {
        const p = Number.parseInt(rest.slice(1), 10);
        if (!Number.isNaN(p) && p > 0 && p <= 65535) {
          return { protocol, username, hostname: ipv6Host, port: p };
        }
      }
      return { protocol, username, hostname: ipv6Host, port: defaultPort };
    }
  }
  const firstColon = hostPort.indexOf(":");
  const lastColon = hostPort.lastIndexOf(":");
  if (firstColon > 0 && firstColon === lastColon) {
    const p = Number.parseInt(hostPort.slice(lastColon + 1), 10);
    if (!Number.isNaN(p) && p > 0 && p <= 65535) {
      return { protocol, username, hostname: hostPort.slice(0, lastColon), port: p };
    }
  }
  return { protocol, username, hostname: hostPort, port: defaultPort };
}
