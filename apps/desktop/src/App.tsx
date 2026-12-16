import {
  AlertCircle,
  ArrowLeftRight,
  Check,
  ClipboardPaste,
  Code2,
  Columns2,
  Eye,
  FolderOpen,
  Keyboard,
  Loader2,
  Maximize2,
  Minimize2,
  Monitor,
  Plus,
  Radio,
  RotateCw,
  Search,
  Server,
  Settings,
  Unplug,
  WifiOff,
  X,
} from "lucide-react";
import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  cancelConnect,
  connectDesktop,
  connectPeerDesktop,
  connectSsh,
  deleteHost,
  deleteSshConfigHost,
  disconnectSession,
  getBootstrap,
  isTauriRuntime,
  listActiveTunnels,
  openLocalShell,
  pollServerTelemetry,
  saveSettings,
  subscribeConnectPhases,
  subscribeTerminalEvents,
  terminalWrite,
  upsertHost,
  upsertSshConfigHost,
} from "./api";
import { HostsDashboard } from "./components/HostsDashboard";
import { AuthPromptModal } from "./components/modals/AuthPromptModal";
import { HostKeyModal } from "./components/modals/HostKeyModal";
import { QuickConnectModal } from "./components/modals/QuickConnectModal";
import { formatPeerId } from "./components/peer/formatPeerId";
import type { TerminalController } from "./components/TerminalPane";
import { Button, ConfirmDialog } from "./components/ui";
import {
  DEFAULT_SETTINGS,
  EMPTY_HOSTS,
  RECONNECT_BACKOFF_SECS,
  connectStepIndex,
  connectStepsFor,
  estimateDesktopSize,
  estimateTerminalSize,
  formatConnectPhase,
  inferDefaultDesktopProtocol,
  isCleanExitReason,
  isDesktopSession,
  metricLevelClass,
  omitKey,
  parseQuickSpec,
  resolveSessionDotClass,
  type DesktopLaunchContext,
  type PendingConnectFlow,
  type PendingConnection,
  type ReconnectState,
  type RightTool,
} from "./hooks/sessionHelpers";
import { useAppShortcuts } from "./hooks/useAppShortcuts";
import { useDesktopFrames } from "./hooks/useDesktopFrames";
import { useDrawerResize } from "./hooks/useDrawerResize";
import { usePeerWorkspace } from "./hooks/usePeerWorkspace";
import { useToast } from "./hooks/useToast";
import { useUpdater } from "./hooks/useUpdater";
import {
  parseIpcError,
  type ActiveTunnelInfo,
  type BastionSettings,
  type ConnectPhase,
  type ConnectRequest,
  type DesktopConnectRequest,
  type DiscoveredPeer,
  type HostKeyPolicy,
  type HostProfile,
  type PeerConnectRequest,
  type ServerTelemetry,
  type SessionSummary,
  type SftpTransferProgress,
  type WorkspaceBootstrap,
} from "./types";

const TerminalPane = lazy(() =>
  import("./components/TerminalPane").then((m) => ({ default: m.TerminalPane })),
);
const RemoteDesktopPane = lazy(() =>
  import("./components/RemoteDesktopPane").then((m) => ({ default: m.RemoteDesktopPane })),
);
const SftpBrowser = lazy(() =>
  import("./components/SftpBrowser").then((m) => ({ default: m.SftpBrowser })),
);
const TunnelsPanel = lazy(() =>
  import("./components/TunnelsPanel").then((m) => ({ default: m.TunnelsPanel })),
);
const SnippetsDrawer = lazy(() =>
  import("./components/SnippetsDrawer").then((m) => ({ default: m.SnippetsDrawer })),
);
const SettingsModal = lazy(() =>
  import("./components/modals/SettingsModal").then((m) => ({ default: m.SettingsModal })),
);
const SshConfigEditorModal = lazy(() =>
  import("./components/modals/SshConfigEditorModal").then((m) => ({
    default: m.SshConfigEditorModal,
  })),
);
const HostModal = lazy(() =>
  import("./components/modals/HostModal").then((m) => ({ default: m.HostModal })),
);
const DesktopLaunchModal = lazy(() =>
  import("./components/modals/DesktopLaunchModal").then((m) => ({
    default: m.DesktopLaunchModal,
  })),
);
const PeerSettingsModal = lazy(() =>
  import("./components/peer/PeerSettingsModal").then((m) => ({ default: m.PeerSettingsModal })),
);
const PeerAccountModal = lazy(() =>
  import("./components/peer/PeerAccountModal").then((m) => ({ default: m.PeerAccountModal })),
);
const PeerApprovalModal = lazy(() =>
  import("./components/peer/PeerApprovalModal").then((m) => ({ default: m.PeerApprovalModal })),
);
const PeerPasswordModal = lazy(() =>
  import("./components/peer/PeerPasswordModal").then((m) => ({ default: m.PeerPasswordModal })),
);

async function resolveStreamCodec(): Promise<"hevc" | "h264"> {
  const { detectHardwareHevcSupport } = await import("./components/RemoteDesktopPane");
  return (await detectHardwareHevcSupport()) ? "hevc" : "h264";
}

function ElapsedTimer({ startedAt }: { startedAt: number }) {
  const [elapsedMs, setElapsedMs] = useState(() => Math.max(0, Date.now() - startedAt));

  useEffect(() => {
    setElapsedMs(Math.max(0, Date.now() - startedAt));
    const timer = window.setInterval(() => {
      setElapsedMs(Math.max(0, Date.now() - startedAt));
    }, 100);
    return () => window.clearInterval(timer);
  }, [startedAt]);

  if (elapsedMs < 300) return null;
  return <> · {(elapsedMs / 1000).toFixed(1)}s</>;
}

export function App() {
  const [boot, setBoot] = useState<WorkspaceBootstrap | null>(null);
  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  const [exitedIds, setExitedIds] = useState<Set<string>>(new Set());
  const [activeTab, setActiveTab] = useState<string>("hosts");
  const [splitSecondId, setSplitSecondId] = useState<string | null>(null);
  const [broadcastMode, setBroadcastMode] = useState(false);
  const [focusedPaneId, setFocusedPaneId] = useState<string | null>(null);
  const [reconnectBySession, setReconnectBySession] = useState<Record<string, ReconnectState>>({});
  const [rightTool, setRightTool] = useState<RightTool>("none");
  const [activeTunnels, setActiveTunnels] = useState<ActiveTunnelInfo[]>([]);
  const [telemetryBySession, setTelemetryBySession] = useState<Record<string, ServerTelemetry>>({});
  const [sftpProgress, setSftpProgress] = useState<SftpTransferProgress | null>(null);
  const [connectingId, setConnectingId] = useState<string | null>(null);
  const [reconnectPhaseBySession, setReconnectPhaseBySession] = useState<
    Record<string, ConnectPhase>
  >({});
  const [reconnectStartedAtBySession, setReconnectStartedAtBySession] = useState<
    Record<string, number>
  >({});
  const [openingLocal, setOpeningLocal] = useState(false);
  const [pendingConnects, setPendingConnects] = useState<PendingConnection[]>([]);
  const [exitReasonBySession, setExitReasonBySession] = useState<Record<string, string>>({});

  const [hostModalOpen, setHostModalOpen] = useState(false);
  const [hostModalTarget, setHostModalTarget] = useState<"vault" | "ssh_config">("vault");
  const [hostModalProtocol, setHostModalProtocol] = useState<"ssh" | "rdp" | "vnc" | "stream">(
    "ssh",
  );
  const [editingHost, setEditingHost] = useState<HostProfile | null>(null);
  const [desktopLaunch, setDesktopLaunch] = useState<DesktopLaunchContext | null>(null);
  const [deletingHost, setDeletingHost] = useState<HostProfile | null>(null);
  const [rawSshConfigOpen, setRawSshConfigOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [hostKeyFlow, setHostKeyFlow] = useState<PendingConnectFlow | null>(null);
  const [authFlow, setAuthFlow] = useState<PendingConnectFlow | null>(null);

  const sessionsRef = useRef<SessionSummary[]>(sessions);
  sessionsRef.current = sessions;
  const controllersRef = useRef<Map<string, TerminalController>>(new Map());
  const connectReqsRef = useRef<Map<string, ConnectRequest>>(new Map());
  const desktopReqsRef = useRef<Map<string, DesktopConnectRequest>>(new Map());
  const peerReqsRef = useRef<Map<string, PeerConnectRequest>>(new Map());
  const pendingConnectsRef = useRef<PendingConnection[]>([]);
  pendingConnectsRef.current = pendingConnects;
  const cancelledPendingIdsRef = useRef<Set<string>>(new Set());
  const closingIdsRef = useRef<Set<string>>(new Set());
  const reconnectRef = useRef<Record<string, ReconnectState>>({});
  reconnectRef.current = reconnectBySession;
  const lastUserInputAtRef = useRef<number>(0);
  const pendingChunksRef = useRef<Map<string, string[]>>(new Map());

  const { toast, notify } = useToast();
  const updater = useUpdater(boot?.settings.auto_check_updates);
  const peer = usePeerWorkspace(notify);
  const {
    discoveredPeers,
    openPeerPasswordPrompt,
    setPeerPasswordPrompt,
  } = peer;
  const desktop = useDesktopFrames();
  const {
    makeDesktopFrameHandler,
    recordDesktopResolution,
    dropPendingFrames,
    cleanupDesktopSession,
    focusDesktop,
  } = desktop;
  const { drawerWidth, resizingDrawer, sessionBodyRef, startDrawerResize } = useDrawerResize();

  const markUserInput = useCallback(() => {
    lastUserInputAtRef.current = Date.now();
  }, []);

  const focusActiveTerminal = useCallback(
    (explicitId?: string | null) => {
      const target = explicitId ?? focusedPaneId ?? (activeTab !== "hosts" ? activeTab : null);
      if (!target) return;
      requestAnimationFrame(() => {
        const termCtrl = controllersRef.current.get(target);
        if (termCtrl) {
          termCtrl.focus();
          return;
        }
        focusDesktop(target);
      });
    },
    [focusedPaneId, activeTab, focusDesktop],
  );

  const refreshBootstrap = useCallback(async () => {
    try {
      const [b, tuns] = await Promise.all([getBootstrap(), listActiveTunnels()]);
      setBoot(b);
      setActiveTunnels(tuns);
    } catch (err) {
      notify(parseIpcError(err).message, true);
    }
  }, [notify]);

  useEffect(() => {
    void refreshBootstrap();
  }, [refreshBootstrap]);

  useEffect(() => {
    const theme = boot?.settings.theme === "light" ? "light" : "dark";
    document.documentElement.dataset.theme = theme;
  }, [boot?.settings.theme]);

  const registerController = useCallback(
    (sessionId: string, ctrl: TerminalController | null) => {
      if (ctrl) {
        controllersRef.current.set(sessionId, ctrl);
        const queued = pendingChunksRef.current.get(sessionId);
        if (queued && queued.length > 0) {
          pendingChunksRef.current.delete(sessionId);
          for (const b64 of queued) {
            ctrl.writeBase64(b64);
          }
        }
      } else {
        controllersRef.current.delete(sessionId);
      }
    },
    [],
  );

  const handleOpenLocalShell = useCallback(async () => {
    if (openingLocal) return;
    setOpeningLocal(true);
    try {
      const { cols, rows } = estimateTerminalSize(rightTool !== "none");
      const summary = await openLocalShell(cols, rows);
      setSessions((prev) => [...prev, summary]);
      setActiveTab(summary.session_id);
      setFocusedPaneId(summary.session_id);
      if (rightTool === "sftp" || rightTool === "tunnels") setRightTool("none");
    } catch (err) {
      notify(parseIpcError(err).message, true);
    } finally {
      setOpeningLocal(false);
    }
  }, [notify, openingLocal, rightTool]);

  const handleOpenLocalShellRef = useRef(handleOpenLocalShell);
  handleOpenLocalShellRef.current = handleOpenLocalShell;

  useEffect(() => {
    let cancelled = false;
    let cleanup: (() => void) | undefined;
    void subscribeTerminalEvents(
      (chunk) => {
        const ctrl = controllersRef.current.get(chunk.session_id);
        if (ctrl) {
          ctrl.writeBase64(chunk.data_b64);
        } else {
          const cur = pendingChunksRef.current.get(chunk.session_id) ?? [];
          if (cur.length >= 256) cur.shift();
          cur.push(chunk.data_b64);
          pendingChunksRef.current.set(chunk.session_id, cur);
        }
      },
      (evt) => {
        setExitedIds((prev) => new Set(prev).add(evt.session_id));
        if (evt.reason?.trim()) {
          setExitReasonBySession((prev) => ({ ...prev, [evt.session_id]: evt.reason.trim() }));
        }
        if (closingIdsRef.current.has(evt.session_id)) {
          closingIdsRef.current.delete(evt.session_id);
          return;
        }
        if (isCleanExitReason(evt.reason)) return;
        if (
          !connectReqsRef.current.has(evt.session_id) &&
          !desktopReqsRef.current.has(evt.session_id) &&
          !peerReqsRef.current.has(evt.session_id)
        ) {
          return;
        }
        setReconnectBySession((prev) => {
          if (prev[evt.session_id]) return prev;
          return {
            ...prev,
            [evt.session_id]: {
              attempt: 1,
              maxAttempts: RECONNECT_BACKOFF_SECS.length,
              secondsLeft: RECONNECT_BACKOFF_SECS[0],
              retrying: false,
              exhausted: false,
            },
          };
        });
      },
      (p) => {
        setSftpProgress(p.done ? null : p);
      },
      () => {
        void handleOpenLocalShellRef.current();
      },
    )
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

  const activeSession = useMemo(
    () => sessions.find((s) => s.session_id === activeTab) ?? null,
    [sessions, activeTab],
  );

  const activePending = useMemo(
    () => pendingConnects.find((p) => p.id === activeTab) ?? null,
    [pendingConnects, activeTab],
  );

  useEffect(() => {
    let cancelled = false;
    let cleanup: (() => void) | undefined;
    void subscribeConnectPhases((evt) => {
      if (evt.connect_id.startsWith("reconnect:")) {
        const sid = evt.connect_id.slice("reconnect:".length);
        setReconnectPhaseBySession((prev) =>
          prev[sid] === evt.phase ? prev : { ...prev, [sid]: evt.phase },
        );
        return;
      }
      const next = pendingConnectsRef.current.map((p) =>
        p.id === evt.connect_id && p.status === "connecting"
          ? { ...p, phase: evt.phase, phaseDetail: evt.detail ?? null }
          : p,
      );
      pendingConnectsRef.current = next;
      setPendingConnects(next);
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

  useEffect(() => {
    if (!activeSession || activeSession.kind !== "ssh" || exitedIds.has(activeSession.session_id)) {
      return;
    }
    let cancelled = false;
    let cpuFollowUpTimer: number | null = null;
    const poll = async (force = false, allowFollowUp = false) => {
      if (document.visibilityState === "hidden") return;
      if (!force && Date.now() - lastUserInputAtRef.current < 2500) return;
      try {
        const t = await pollServerTelemetry(activeSession.session_id);
        if (!cancelled) {
          setTelemetryBySession((prev) => ({ ...prev, [activeSession.session_id]: t }));
          if (allowFollowUp && t.available && t.cpu_percent == null) {
            cpuFollowUpTimer = window.setTimeout(() => void poll(true, false), 1600);
          }
        }
        const tuns = await listActiveTunnels();
        if (!cancelled) setActiveTunnels(tuns);
      } catch {
        // Ignore transient probe errors
      }
    };
    const initialDelayMs = isTauriRuntime() ? 550 : 120;
    const firstTimer = window.setTimeout(() => void poll(true, true), initialDelayMs);
    const timer = window.setInterval(() => void poll(false, false), 10_000);
    return () => {
      cancelled = true;
      window.clearTimeout(firstTimer);
      if (cpuFollowUpTimer !== null) window.clearTimeout(cpuFollowUpTimer);
      window.clearInterval(timer);
    };
  }, [activeSession, exitedIds]);

  const removePendingConnect = useCallback(
    (pendingId: string, fallbackTab?: string) => {
      const next = pendingConnectsRef.current.filter((p) => p.id !== pendingId);
      pendingConnectsRef.current = next;
      setPendingConnects(next);
      setActiveTab((cur) => {
        if (cur !== pendingId) return cur;
        if (fallbackTab) return fallbackTab;
        if (next.length > 0) return next[next.length - 1].id;
        return sessions.length > 0 ? sessions[sessions.length - 1].session_id : "hosts";
      });
    },
    [sessions],
  );

  const handleCancelPendingConnect = useCallback(
    (pendingId: string) => {
      cancelledPendingIdsRef.current.add(pendingId);
      void cancelConnect(pendingId).catch(() => {});
      removePendingConnect(pendingId, "hosts");
    },
    [removePendingConnect],
  );

  const handleCancelReconnect = useCallback((sessionId: string) => {
    void cancelConnect(`reconnect:${sessionId}`).catch(() => {});
    setConnectingId((cur) => (cur === sessionId ? null : cur));
    setReconnectPhaseBySession((prev) => omitKey(prev, sessionId));
    setReconnectStartedAtBySession((prev) => omitKey(prev, sessionId));
  }, []);

  const executeConnect = useCallback(
    async (
      req: ConnectRequest,
      openTool?: "sftp",
      savePasswordToKeychain = false,
      replaceSessionId?: string,
      hostKeyOverride?: string,
      reusePendingId?: string,
    ) => {
      const hostKey =
        hostKeyOverride ??
        req.host_id ??
        (req.name ? `sshcfg:${req.name}` : `quick:${req.username}@${req.hostname}:${req.port}`);

      let pendingId: string | undefined;
      if (!replaceSessionId) {
        if (!reusePendingId) {
          const dup = pendingConnectsRef.current.find(
            (p) => p.hostKey === hostKey && p.status === "connecting",
          );
          if (dup) {
            setActiveTab(dup.id);
            return;
          }
        }
        pendingId =
          reusePendingId ?? `pending-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
        cancelledPendingIdsRef.current.delete(pendingId);
        const initialPhase: ConnectPhase = req.proxy_jump ? "proxy_jump" : "tcp_connecting";
        const item: PendingConnection = {
          id: pendingId,
          hostKey,
          protocol: "ssh",
          label: req.name?.trim() || `${req.username}@${req.hostname}`,
          username: req.username,
          hostname: req.hostname,
          port: req.port,
          proxyJump: req.proxy_jump ?? null,
          startedAt: Date.now(),
          req: { ...req, password: null, passphrase: null },
          openTool,
          status: "connecting",
          phase: initialPhase,
          phaseDetail: null,
        };
        const nextList = reusePendingId
          ? pendingConnectsRef.current.some((p) => p.id === reusePendingId)
            ? pendingConnectsRef.current.map((p) => (p.id === reusePendingId ? item : p))
            : [...pendingConnectsRef.current, item]
          : [...pendingConnectsRef.current, item];
        pendingConnectsRef.current = nextList;
        setPendingConnects(nextList);
        setActiveTab(pendingId);
      } else {
        setConnectingId(replaceSessionId);
        setReconnectStartedAtBySession((prev) => ({
          ...prev,
          [replaceSessionId]: prev[replaceSessionId] ?? Date.now(),
        }));
        setReconnectPhaseBySession((prev) => ({
          ...prev,
          [replaceSessionId]: req.proxy_jump ? "proxy_jump" : "tcp_connecting",
        }));
      }

      const connectId = pendingId ?? (replaceSessionId ? `reconnect:${replaceSessionId}` : undefined);

      try {
        const summary = await connectSsh(req, savePasswordToKeychain, connectId);

        if (pendingId && cancelledPendingIdsRef.current.has(pendingId)) {
          cancelledPendingIdsRef.current.delete(pendingId);
          void disconnectSession(summary.session_id).catch(() => {});
          return;
        }

        connectReqsRef.current.set(summary.session_id, {
          ...req,
          password: null,
          passphrase: null,
        });

        if (pendingId) {
          const remaining = pendingConnectsRef.current.filter((p) => p.id !== pendingId);
          pendingConnectsRef.current = remaining;
          setPendingConnects(remaining);
        }

        if (replaceSessionId) {
          connectReqsRef.current.delete(replaceSessionId);
          setReconnectBySession((prev) => omitKey(prev, replaceSessionId));
          setExitReasonBySession((prev) => omitKey(prev, replaceSessionId));
          setExitedIds((prev) => {
            const next = new Set(prev);
            next.delete(replaceSessionId);
            return next;
          });
          setSessions((prev) =>
            prev.map((s) => (s.session_id === replaceSessionId ? summary : s)),
          );
          setActiveTab((cur) => (cur === replaceSessionId ? summary.session_id : cur));
          setFocusedPaneId((cur) => (cur === replaceSessionId ? summary.session_id : cur));
          setSplitSecondId((cur) => (cur === replaceSessionId ? summary.session_id : cur));
        } else {
          setSessions((prev) => [...prev, summary]);
          setActiveTab((cur) => (cur === pendingId || cur === "hosts" ? summary.session_id : cur));
          setFocusedPaneId(summary.session_id);
        }
        if (openTool === "sftp") setRightTool("sftp");
        void refreshBootstrap();
      } catch (rawErr) {
        if (pendingId && cancelledPendingIdsRef.current.has(pendingId)) {
          cancelledPendingIdsRef.current.delete(pendingId);
          return;
        }
        const err = parseIpcError(rawErr);
        if (err.code === "CANCELLED") return;
        if (err.code === "HOST_KEY_UNKNOWN" || err.code === "HOST_KEY_MISMATCH") {
          setHostKeyFlow({
            kind: "ssh",
            req,
            hostKey,
            pendingId,
            openTool,
            replaceSessionId,
            error: err,
          });
        } else if (err.code === "AUTH_FAILED") {
          setAuthFlow({
            kind: "ssh",
            req,
            hostKey,
            pendingId,
            openTool,
            replaceSessionId,
            error: err,
          });
        } else if (pendingId) {
          const updated = pendingConnectsRef.current.map((p) =>
            p.id === pendingId ? { ...p, status: "error" as const, errorMessage: err.message } : p,
          );
          pendingConnectsRef.current = updated;
          setPendingConnects(updated);
        } else {
          notify(err.message, true);
        }
      } finally {
        if (replaceSessionId) {
          setConnectingId((cur) => (cur === replaceSessionId ? null : cur));
          setReconnectPhaseBySession((prev) => omitKey(prev, replaceSessionId));
          setReconnectStartedAtBySession((prev) => omitKey(prev, replaceSessionId));
        }
      }
    },
    [notify, refreshBootstrap],
  );

  const executeDesktopConnect = useCallback(
    async (
      req: DesktopConnectRequest,
      savePasswordToKeychain = false,
      replaceSessionId?: string,
      hostKeyOverride?: string,
      reusePendingId?: string,
    ) => {
      const rawProto = req.protocol.toLowerCase();
      const proto: "rdp" | "vnc" | "stream" =
        rawProto === "stream" ? "stream" : rawProto === "vnc" ? "vnc" : "rdp";
      const hostKey =
        hostKeyOverride ??
        req.host_id ??
        `__quick__:${proto}://${req.username}@${req.hostname}:${req.port}`;

      let pendingId: string | undefined;
      if (!replaceSessionId) {
        if (!reusePendingId) {
          const dup = pendingConnectsRef.current.find(
            (p) => p.hostKey === hostKey && p.status === "connecting",
          );
          if (dup) {
            setActiveTab(dup.id);
            return;
          }
        }
        pendingId =
          reusePendingId ?? `pending-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
        cancelledPendingIdsRef.current.delete(pendingId);
        const initialPhase: ConnectPhase = req.proxy_jump ? "proxy_jump" : "tcp_connecting";
        const item: PendingConnection = {
          id: pendingId,
          hostKey,
          protocol: proto,
          label:
            req.name?.trim() || (req.username ? `${req.username}@${req.hostname}` : req.hostname),
          username: req.username,
          hostname: req.hostname,
          port: req.port,
          proxyJump: req.proxy_jump ?? null,
          startedAt: Date.now(),
          desktopReq: { ...req, password: null },
          status: "connecting",
          phase: initialPhase,
          phaseDetail: null,
        };
        const nextList = reusePendingId
          ? pendingConnectsRef.current.some((p) => p.id === reusePendingId)
            ? pendingConnectsRef.current.map((p) => (p.id === reusePendingId ? item : p))
            : [...pendingConnectsRef.current, item]
          : [...pendingConnectsRef.current, item];
        pendingConnectsRef.current = nextList;
        setPendingConnects(nextList);
        setActiveTab(pendingId);
      } else {
        setConnectingId(replaceSessionId);
        setReconnectStartedAtBySession((prev) => ({
          ...prev,
          [replaceSessionId]: prev[replaceSessionId] ?? Date.now(),
        }));
        setReconnectPhaseBySession((prev) => ({
          ...prev,
          [replaceSessionId]: req.proxy_jump ? "proxy_jump" : "tcp_connecting",
        }));
      }

      const connectId = pendingId ?? (replaceSessionId ? `reconnect:${replaceSessionId}` : undefined);
      const { onFrame, bindSession } = makeDesktopFrameHandler();

      try {
        const effectiveReq =
          proto === "stream" && !req.codec
            ? { ...req, codec: await resolveStreamCodec() }
            : req;
        const summary = await connectDesktop(
          effectiveReq,
          onFrame,
          savePasswordToKeychain,
          connectId,
        );

        if (pendingId && cancelledPendingIdsRef.current.has(pendingId)) {
          cancelledPendingIdsRef.current.delete(pendingId);
          void disconnectSession(summary.session_id).catch(() => {});
          return;
        }

        bindSession(summary.session_id);
        desktopReqsRef.current.set(summary.session_id, { ...req, password: null });
        if (summary.desktop_width && summary.desktop_height) {
          recordDesktopResolution(
            summary.session_id,
            summary.desktop_width || req.width,
            summary.desktop_height || req.height,
          );
        }

        if (pendingId) {
          const remaining = pendingConnectsRef.current.filter((p) => p.id !== pendingId);
          pendingConnectsRef.current = remaining;
          setPendingConnects(remaining);
        }

        if (replaceSessionId) {
          desktopReqsRef.current.delete(replaceSessionId);
          dropPendingFrames(replaceSessionId);
          setReconnectBySession((prev) => omitKey(prev, replaceSessionId));
          setExitReasonBySession((prev) => omitKey(prev, replaceSessionId));
          setExitedIds((prev) => {
            const next = new Set(prev);
            next.delete(replaceSessionId);
            return next;
          });
          setSessions((prev) =>
            prev.map((s) => (s.session_id === replaceSessionId ? summary : s)),
          );
          setActiveTab((cur) => (cur === replaceSessionId ? summary.session_id : cur));
          setFocusedPaneId((cur) => (cur === replaceSessionId ? summary.session_id : cur));
        } else {
          setSessions((prev) => [...prev, summary]);
          setActiveTab((cur) => (cur === pendingId || cur === "hosts" ? summary.session_id : cur));
          setFocusedPaneId(summary.session_id);
          setSplitSecondId(null);
          setRightTool("none");
        }
        void refreshBootstrap();
      } catch (rawErr) {
        if (pendingId && cancelledPendingIdsRef.current.has(pendingId)) {
          cancelledPendingIdsRef.current.delete(pendingId);
          return;
        }
        const err = parseIpcError(rawErr);
        if (err.code === "CANCELLED") return;
        if (err.code === "HOST_KEY_UNKNOWN" || err.code === "HOST_KEY_MISMATCH") {
          setHostKeyFlow({
            kind: "desktop",
            req,
            hostKey,
            pendingId,
            replaceSessionId,
            error: err,
          });
        } else if (err.code === "AUTH_FAILED") {
          setAuthFlow({
            kind: "desktop",
            req,
            hostKey,
            pendingId,
            replaceSessionId,
            error: err,
          });
        } else if (pendingId) {
          const updated = pendingConnectsRef.current.map((p) =>
            p.id === pendingId ? { ...p, status: "error" as const, errorMessage: err.message } : p,
          );
          pendingConnectsRef.current = updated;
          setPendingConnects(updated);
        } else {
          notify(err.message, true);
        }
      } finally {
        if (replaceSessionId) {
          setConnectingId((cur) => (cur === replaceSessionId ? null : cur));
          setReconnectPhaseBySession((prev) => omitKey(prev, replaceSessionId));
          setReconnectStartedAtBySession((prev) => omitKey(prev, replaceSessionId));
        }
      }
    },
    [dropPendingFrames, makeDesktopFrameHandler, notify, recordDesktopResolution, refreshBootstrap],
  );

  const executePeerConnect = useCallback(
    async (
      req: PeerConnectRequest,
      reusePendingId?: string,
      replaceSessionId?: string,
    ) => {
      const normId = req.target_device_id.replace(/\D/g, "");
      const hostKey = `peer:${normId}`;
      let pendingId: string | undefined;
      const label = req.target_name?.trim() || formatPeerId(normId);
      if (!replaceSessionId) {
        if (!reusePendingId) {
          const dup = pendingConnectsRef.current.find(
            (p) => p.hostKey === hostKey && p.status === "connecting",
          );
          if (dup) {
            setActiveTab(dup.id);
            return;
          }
        }

        pendingId =
          reusePendingId ?? `pending-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
        cancelledPendingIdsRef.current.delete(pendingId);
        const item: PendingConnection = {
          id: pendingId,
          hostKey,
          protocol: "stream",
          label,
          username: "",
          hostname: formatPeerId(normId),
          port: 0,
          startedAt: Date.now(),
          peerReq: { ...req, password: null },
          status: "connecting",
          phase: "tcp_connecting",
          phaseDetail: null,
        };
        const nextList = reusePendingId
          ? pendingConnectsRef.current.some((p) => p.id === reusePendingId)
            ? pendingConnectsRef.current.map((p) => (p.id === reusePendingId ? item : p))
            : [...pendingConnectsRef.current, item]
          : [...pendingConnectsRef.current, item];
        pendingConnectsRef.current = nextList;
        setPendingConnects(nextList);
        setActiveTab(pendingId);
      } else {
        setConnectingId(replaceSessionId);
        setReconnectStartedAtBySession((prev) => ({
          ...prev,
          [replaceSessionId]: prev[replaceSessionId] ?? Date.now(),
        }));
        setReconnectPhaseBySession((prev) => ({
          ...prev,
          [replaceSessionId]: "tcp_connecting",
        }));
      }

      const connectId = pendingId ?? (replaceSessionId ? `reconnect:${replaceSessionId}` : undefined);
      const { onFrame, bindSession } = makeDesktopFrameHandler();
      try {
        const effectiveReq = req.codec
          ? req
          : { ...req, codec: await resolveStreamCodec() };
        const summary = await connectPeerDesktop(effectiveReq, onFrame, connectId);
        if (pendingId && cancelledPendingIdsRef.current.has(pendingId)) {
          cancelledPendingIdsRef.current.delete(pendingId);
          void disconnectSession(summary.session_id).catch(() => {});
          return;
        }

        bindSession(summary.session_id);
        peerReqsRef.current.set(summary.session_id, { ...req, password: null });
        if (summary.desktop_width && summary.desktop_height) {
          recordDesktopResolution(
            summary.session_id,
            summary.desktop_width || req.width,
            summary.desktop_height || req.height,
          );
        }
        if (pendingId) {
          const remaining = pendingConnectsRef.current.filter((p) => p.id !== pendingId);
          pendingConnectsRef.current = remaining;
          setPendingConnects(remaining);
        }
        if (replaceSessionId) {
          peerReqsRef.current.delete(replaceSessionId);
          dropPendingFrames(replaceSessionId);
          setReconnectBySession((prev) => omitKey(prev, replaceSessionId));
          setExitReasonBySession((prev) => omitKey(prev, replaceSessionId));
          setExitedIds((prev) => {
            const next = new Set(prev);
            next.delete(replaceSessionId);
            return next;
          });
          setSessions((prev) =>
            prev.map((s) => (s.session_id === replaceSessionId ? summary : s)),
          );
          setActiveTab((cur) => (cur === replaceSessionId ? summary.session_id : cur));
          setFocusedPaneId((cur) => (cur === replaceSessionId ? summary.session_id : cur));
        } else {
          setSessions((prev) => [...prev, summary]);
          setActiveTab((cur) => (cur === pendingId || cur === "hosts" ? summary.session_id : cur));
          setFocusedPaneId(summary.session_id);
          setSplitSecondId(null);
          setRightTool("none");
        }
      } catch (rawErr) {
        if (pendingId && cancelledPendingIdsRef.current.has(pendingId)) {
          cancelledPendingIdsRef.current.delete(pendingId);
          return;
        }
        const err = parseIpcError(rawErr);
        if (err.code === "CANCELLED") return;
        if (err.code === "AUTH_FAILED" && err.message.includes("密码")) {
          setPeerPasswordPrompt({
            deviceId: normId,
            deviceName: label,
            pubkeyB64: req.expected_pubkey_b64 ?? null,
            lanAddrs: req.lan_addrs,
            pendingId,
            errorMessage: err.message,
          });
          return;
        }
        if (pendingId) {
          const updated = pendingConnectsRef.current.map((p) =>
            p.id === pendingId ? { ...p, status: "error" as const, errorMessage: err.message } : p,
          );
          pendingConnectsRef.current = updated;
          setPendingConnects(updated);
        } else {
          notify(err.message, true);
        }
      } finally {
        if (replaceSessionId) {
          setConnectingId((cur) => (cur === replaceSessionId ? null : cur));
          setReconnectPhaseBySession((prev) => omitKey(prev, replaceSessionId));
          setReconnectStartedAtBySession((prev) => omitKey(prev, replaceSessionId));
        }
      }
    },
    [
      dropPendingFrames,
      makeDesktopFrameHandler,
      notify,
      recordDesktopResolution,
      setPeerPasswordPrompt,
    ],
  );

  const handleConnectHost = useCallback(
    async (
      host: HostProfile,
      openTool?: "sftp",
      transientPassword?: string | null,
      transientPassphrase?: string | null,
    ) => {
      const policy: HostKeyPolicy =
        boot?.settings.strict_host_key === false ? "trust_and_save" : "strict";
      const proto = (host.protocol || "ssh").toLowerCase();

      if (proto === "rdp" || proto === "vnc" || proto === "stream") {
        const est = estimateDesktopSize(proto === "stream");
        const width = host.desktop_width || est.width;
        const height = host.desktop_height || est.height;
        const matchingLiveSsh = sessions.find(
          (s) =>
            s.kind === "ssh" &&
            !exitedIds.has(s.session_id) &&
            ((host.proxy_jump && (s.label === host.proxy_jump || s.hostname === host.proxy_jump)) ||
              (proto === "stream" && (s.label === host.name || s.hostname === host.hostname))),
        );
        const desktopReq: DesktopConnectRequest = {
          host_id: host.source === "vault" ? host.id : null,
          name: host.name,
          protocol: proto,
          hostname: host.hostname,
          port: host.port || (proto === "stream" ? 22 : proto === "rdp" ? 3389 : 5900),
          username: host.username,
          domain: host.domain ?? null,
          password: transientPassword || null,
          proxy_jump: host.proxy_jump ?? null,
          tunnel_session_id: matchingLiveSsh?.session_id ?? null,
          width,
          height,
          host_key_policy: policy,
        };
        if (proto === "rdp" && !host.has_saved_password && !transientPassword) {
          setAuthFlow({
            kind: "desktop",
            req: desktopReq,
            hostKey: host.id,
            error: { code: "AUTH_FAILED", message: "请输入登录密码" },
          });
          return;
        }
        await executeDesktopConnect(desktopReq, false, undefined, host.id);
        return;
      }

      const { cols, rows } = estimateTerminalSize(openTool === "sftp" || rightTool !== "none");
      const req: ConnectRequest = {
        host_id: host.source === "vault" ? host.id : null,
        name: host.name,
        hostname: host.hostname,
        port: host.port,
        username: host.username,
        auth_kind: host.auth_kind,
        password: transientPassword || null,
        identity_file: host.identity_file ?? null,
        passphrase: transientPassphrase || null,
        proxy_jump: host.proxy_jump ?? null,
        keepalive_secs: host.keepalive_secs || boot?.settings.default_keepalive_secs || 20,
        forward_agent: Boolean(host.forward_agent),
        cols,
        rows,
        startup_command: host.startup_command ?? null,
        host_key_policy: policy,
      };
      if (host.auth_kind === "password" && !host.has_saved_password && !transientPassword) {
        setAuthFlow({
          kind: "ssh",
          req,
          hostKey: host.id,
          openTool,
          error: { code: "AUTH_FAILED", message: "请输入登录密码" },
        });
        return;
      }
      await executeConnect(req, openTool, false, undefined, host.id);
    },
    [boot?.settings, executeConnect, executeDesktopConnect, exitedIds, rightTool, sessions],
  );

  const findLinkedDesktopHost = useCallback(
    (label: string, hostname: string): HostProfile | null => {
      return (
        (boot?.vault_hosts ?? []).find((h) => {
          const p = (h.protocol || "ssh").toLowerCase();
          if (p !== "rdp" && p !== "vnc" && p !== "stream") return false;
          return h.proxy_jump === label || h.hostname === hostname;
        }) ?? null
      );
    },
    [boot?.vault_hosts],
  );

  const handleOpenDesktopFromSshSession = useCallback(
    async (session: SessionSummary) => {
      const tel = telemetryBySession[session.session_id];
      const isDarwin = Boolean(tel?.os_name && /darwin|mac/i.test(tel.os_name));
      const linked = findLinkedDesktopHost(session.label, session.hostname);
      const detectedProto =
        tel?.desktop_protocol && tel.desktop_port
          ? tel.desktop_protocol.toLowerCase() === "vnc"
            ? "vnc"
            : "rdp"
          : null;
      const linkedProto = (linked?.protocol || "").toLowerCase();
      const linkedMatchesLive = Boolean(
        linked &&
          (isDarwin
            ? linkedProto === "stream" || linkedProto === "vnc"
            : !detectedProto ||
              (linkedProto === detectedProto &&
                (linked.port || (detectedProto === "vnc" ? 5900 : 3389)) === tel?.desktop_port)),
      );
      if (linked && linkedMatchesLive) {
        await handleConnectHost(linked);
        return;
      }

      const allKnownHosts = [
        ...(boot?.vault_hosts ?? []),
        ...(boot?.ssh_config_hosts ?? []),
      ];
      const hasAlias = allKnownHosts.some((h) => h.name === session.label);
      const jumpSpec = hasAlias
        ? session.label
        : `${session.username}@${session.hostname}:${session.port || 22}`;

      if (isDarwin) {
        const est = estimateDesktopSize(true);
        const policy: HostKeyPolicy =
          boot?.settings.strict_host_key === false ? "trust_and_save" : "strict";
        const desktopReq: DesktopConnectRequest = {
          name: `${session.label} · 桌面`,
          protocol: "stream",
          hostname: session.hostname,
          port: session.port || 22,
          username: session.username,
          proxy_jump: jumpSpec,
          tunnel_session_id: session.session_id,
          width: est.width,
          height: est.height,
          host_key_policy: policy,
        };
        await executeDesktopConnect(
          desktopReq,
          false,
          undefined,
          `session-desktop:${session.session_id}:stream`,
        );
        return;
      }

      if (detectedProto && tel?.desktop_port) {
        const est = estimateDesktopSize();
        const policy: HostKeyPolicy =
          boot?.settings.strict_host_key === false ? "trust_and_save" : "strict";
        const desktopReq: DesktopConnectRequest = {
          name: `${session.label} · 桌面`,
          protocol: detectedProto,
          hostname: "127.0.0.1",
          port: tel.desktop_port,
          username: linked?.username || session.username,
          proxy_jump: jumpSpec,
          tunnel_session_id: session.session_id,
          width: est.width,
          height: est.height,
          host_key_policy: policy,
        };
        await executeDesktopConnect(
          desktopReq,
          false,
          undefined,
          `session-desktop:${session.session_id}:${detectedProto}:${tel.desktop_port}`,
        );
        return;
      }

      setDesktopLaunch({
        sourceLabel: session.label,
        sourceHostname: session.hostname,
        sourceUsername: linked?.username || session.username,
        tunnelJumpName: jumpSpec,
        tunnelSessionId: session.session_id,
        defaultProtocol: inferDefaultDesktopProtocol(
          session.label,
          session.hostname,
          tel?.os_name,
        ),
        detectedProtocol: null,
        detectedPort: null,
        desktopEnvAvailable: Boolean(tel?.desktop_env_available),
      });
    },
    [
      boot?.settings.strict_host_key,
      boot?.ssh_config_hosts,
      boot?.vault_hosts,
      executeDesktopConnect,
      findLinkedDesktopHost,
      handleConnectHost,
      telemetryBySession,
    ],
  );

  const handleOpenDesktopForHost = useCallback(
    async (host: HostProfile) => {
      const liveSsh = sessions.find(
        (s) =>
          s.kind === "ssh" &&
          !exitedIds.has(s.session_id) &&
          (s.host_id === host.id || s.label === host.name),
      );
      if (liveSsh) {
        await handleOpenDesktopFromSshSession(liveSsh);
        return;
      }
      const linked = findLinkedDesktopHost(host.name, host.hostname);
      if (linked) {
        await handleConnectHost(linked);
        return;
      }
      setDesktopLaunch({
        sourceLabel: host.name,
        sourceHostname: host.hostname,
        sourceUsername: host.username,
        tunnelJumpName: host.name,
        tunnelSessionId: null,
        defaultProtocol: inferDefaultDesktopProtocol(host.name, host.hostname),
        detectedProtocol: null,
        detectedPort: null,
        desktopEnvAvailable: false,
      });
    },
    [
      exitedIds,
      findLinkedDesktopHost,
      handleConnectHost,
      handleOpenDesktopFromSshSession,
      sessions,
    ],
  );

  const handleQuickConnect = useCallback(
    async (spec: string) => {
      const trimmed = spec.trim();
      const lower = trimmed.toLowerCase();
      if (lower.startsWith("peer://") || /^\d{3}[\s-]?\d{3}[\s-]?\d{3}$/.test(trimmed)) {
        const digits = trimmed.replace(/^peer:\/\//i, "").replace(/\D/g, "");
        if (digits.length === 9) {
          const found = discoveredPeers.find((p) => p.device_id === digits);
          const est = estimateDesktopSize(true);
          await executePeerConnect({
            target_device_id: digits,
            target_name: found?.device_name ?? null,
            expected_pubkey_b64: found?.pubkey_b64 ?? null,
            lan_addrs: found?.lan_addrs ?? [],
            password: null,
            request_trust: true,
            width: est.width,
            height: est.height,
          });
          return;
        }
      }
      const combinedHosts = [...(boot?.vault_hosts ?? []), ...(boot?.ssh_config_hosts ?? [])];
      const match =
        combinedHosts.find((h) => h.name === trimmed) ??
        combinedHosts.find(
          (h) =>
            h.source === "ssh_config" && h.tags.some((t) => t.toLowerCase() === lower),
        );
      if (match) {
        await handleConnectHost(match);
        return;
      }
      const parsed = parseQuickSpec(spec, boot?.default_user ?? "root");
      const policy: HostKeyPolicy =
        boot?.settings.strict_host_key === false ? "trust_and_save" : "strict";
      if (parsed.protocol === "rdp" || parsed.protocol === "vnc" || parsed.protocol === "stream") {
        const est = estimateDesktopSize(parsed.protocol === "stream");
        const desktopReq: DesktopConnectRequest = {
          protocol: parsed.protocol,
          hostname: parsed.hostname,
          port: parsed.port,
          username: parsed.username,
          width: est.width,
          height: est.height,
          host_key_policy: policy,
        };
        await executeDesktopConnect(
          desktopReq,
          false,
          undefined,
          `__quick__:${parsed.protocol}://${parsed.username}@${parsed.hostname}:${parsed.port}`,
        );
        return;
      }
      const { cols, rows } = estimateTerminalSize(rightTool !== "none");
      const req: ConnectRequest = {
        hostname: parsed.hostname,
        port: parsed.port,
        username: parsed.username,
        auth_kind: "auto",
        keepalive_secs: boot?.settings.default_keepalive_secs || 20,
        cols,
        rows,
        host_key_policy: policy,
      };
      await executeConnect(
        req,
        undefined,
        false,
        undefined,
        `__quick__:${parsed.username}@${parsed.hostname}:${parsed.port}`,
      );
    },
    [
      boot,
      executeConnect,
      executeDesktopConnect,
      executePeerConnect,
      handleConnectHost,
      discoveredPeers,
      rightTool,
    ],
  );

  const handleCloseSession = useCallback(
    async (sessionId: string) => {
      closingIdsRef.current.add(sessionId);
      setReconnectBySession((prev) => omitKey(prev, sessionId));
      try {
        await disconnectSession(sessionId);
      } catch {
        // Ignore already closed
      }
      connectReqsRef.current.delete(sessionId);
      desktopReqsRef.current.delete(sessionId);
      peerReqsRef.current.delete(sessionId);
      cleanupDesktopSession(sessionId);
      setExitReasonBySession((prev) => omitKey(prev, sessionId));
      const nextSessions = sessionsRef.current.filter((s) => s.session_id !== sessionId);
      sessionsRef.current = nextSessions;
      setSessions(nextSessions);
      if (activeTab === sessionId) {
        setActiveTab(
          nextSessions.length > 0 ? nextSessions[nextSessions.length - 1].session_id : "hosts",
        );
      }
      if (splitSecondId === sessionId) {
        setSplitSecondId(null);
        setBroadcastMode(false);
      }
      setExitedIds((prev) => {
        if (!prev.has(sessionId)) return prev;
        const next = new Set(prev);
        next.delete(sessionId);
        return next;
      });
      setTelemetryBySession((prev) => omitKey(prev, sessionId));
      pendingChunksRef.current.delete(sessionId);
      try {
        const tuns = await listActiveTunnels();
        setActiveTunnels(tuns);
      } catch {
        // Ignore transient tunnel refresh failure on tab close
      }
    },
    [activeTab, cleanupDesktopSession, splitSecondId],
  );

  const cancelAutoReconnect = useCallback((sessionId: string) => {
    setReconnectBySession((prev) => omitKey(prev, sessionId));
  }, []);

  const handleReconnectSession = useCallback(
    async (sessionId: string) => {
      if (connectingId === sessionId) return;
      const savedPeerReq = peerReqsRef.current.get(sessionId);
      if (savedPeerReq) {
        cancelAutoReconnect(sessionId);
        closingIdsRef.current.add(sessionId);
        void disconnectSession(sessionId).catch(() => {});
        await executePeerConnect(savedPeerReq, undefined, sessionId);
        return;
      }
      const savedDesktopReq = desktopReqsRef.current.get(sessionId);
      if (savedDesktopReq) {
        setConnectingId(sessionId);
        setReconnectStartedAtBySession((prev) => ({ ...prev, [sessionId]: Date.now() }));
        setReconnectPhaseBySession((prev) => ({
          ...prev,
          [sessionId]: savedDesktopReq.proxy_jump ? "proxy_jump" : "tcp_connecting",
        }));
        cancelAutoReconnect(sessionId);
        closingIdsRef.current.add(sessionId);
        void disconnectSession(sessionId).catch(() => {});
        await executeDesktopConnect(savedDesktopReq, false, sessionId);
        return;
      }
      const savedReq = connectReqsRef.current.get(sessionId);
      if (!savedReq) return;
      setConnectingId(sessionId);
      setReconnectStartedAtBySession((prev) => ({ ...prev, [sessionId]: Date.now() }));
      setReconnectPhaseBySession((prev) => ({
        ...prev,
        [sessionId]: savedReq.proxy_jump ? "proxy_jump" : "tcp_connecting",
      }));
      cancelAutoReconnect(sessionId);
      closingIdsRef.current.add(sessionId);
      void disconnectSession(sessionId).catch(() => {});
      await executeConnect(savedReq, undefined, false, sessionId);
    },
    [cancelAutoReconnect, connectingId, executeConnect, executeDesktopConnect, executePeerConnect],
  );

  const attemptAutoReconnect = useCallback(
    async (sessionId: string, attempt: number) => {
      const savedPeerReq = peerReqsRef.current.get(sessionId);
      const savedDesktopReq = desktopReqsRef.current.get(sessionId);
      const savedReq = connectReqsRef.current.get(sessionId);
      if (!savedReq && !savedDesktopReq && !savedPeerReq) {
        cancelAutoReconnect(sessionId);
        return;
      }
      setReconnectBySession((prev) => {
        const cur = prev[sessionId];
        if (!cur) return prev;
        return { ...prev, [sessionId]: { ...cur, retrying: true, secondsLeft: 0 } };
      });
      setReconnectStartedAtBySession((prev) => ({ ...prev, [sessionId]: Date.now() }));
      setReconnectPhaseBySession((prev) => ({
        ...prev,
        [sessionId]: (savedDesktopReq?.proxy_jump ?? savedReq?.proxy_jump)
          ? "proxy_jump"
          : "tcp_connecting",
      }));
      try {
        let summary: SessionSummary;
        let bindDesktopSession: ((sid: string) => void) | null = null;
        if (savedPeerReq) {
          const { onFrame, bindSession } = makeDesktopFrameHandler();
          bindDesktopSession = bindSession;
          summary = await connectPeerDesktop(savedPeerReq, onFrame, `reconnect:${sessionId}`);
        } else if (savedDesktopReq) {
          const { onFrame, bindSession } = makeDesktopFrameHandler();
          bindDesktopSession = bindSession;
          summary = await connectDesktop(savedDesktopReq, onFrame, false, `reconnect:${sessionId}`);
        } else {
          summary = await connectSsh(savedReq!, false, `reconnect:${sessionId}`);
        }

        if (
          closingIdsRef.current.has(sessionId) ||
          !sessionsRef.current.some((s) => s.session_id === sessionId)
        ) {
          void disconnectSession(summary.session_id).catch(() => {});
          return;
        }

        if (savedPeerReq) {
          bindDesktopSession?.(summary.session_id);
          peerReqsRef.current.delete(sessionId);
          peerReqsRef.current.set(summary.session_id, { ...savedPeerReq, password: null });
        } else if (savedDesktopReq) {
          bindDesktopSession?.(summary.session_id);
          desktopReqsRef.current.delete(sessionId);
          desktopReqsRef.current.set(summary.session_id, { ...savedDesktopReq, password: null });
        } else {
          connectReqsRef.current.delete(sessionId);
          connectReqsRef.current.set(summary.session_id, {
            ...savedReq!,
            password: null,
            passphrase: null,
          });
        }
        setReconnectBySession((prev) => omitKey(prev, sessionId));
        setExitReasonBySession((prev) => omitKey(prev, sessionId));
        setExitedIds((prev) => {
          const next = new Set(prev);
          next.delete(sessionId);
          return next;
        });
        setSessions((prev) =>
          prev.map((s) => (s.session_id === sessionId ? summary : s)),
        );
        setActiveTab((cur) => (cur === sessionId ? summary.session_id : cur));
        setFocusedPaneId((cur) => (cur === sessionId ? summary.session_id : cur));
        setSplitSecondId((cur) => (cur === sessionId ? summary.session_id : cur));
        await refreshBootstrap();
      } catch (rawErr) {
        const err = parseIpcError(rawErr);
        if (err.code === "CANCELLED" || closingIdsRef.current.has(sessionId)) return;
        if (err.code === "HOST_KEY_UNKNOWN" || err.code === "HOST_KEY_MISMATCH") {
          cancelAutoReconnect(sessionId);
          if (savedDesktopReq) {
            setHostKeyFlow({
              kind: "desktop",
              req: savedDesktopReq,
              replaceSessionId: sessionId,
              error: err,
            });
          } else if (savedReq) {
            setHostKeyFlow({
              kind: "ssh",
              req: savedReq,
              replaceSessionId: sessionId,
              error: err,
            });
          }
        } else if (err.code === "AUTH_FAILED") {
          cancelAutoReconnect(sessionId);
          if (savedDesktopReq) {
            setAuthFlow({
              kind: "desktop",
              req: savedDesktopReq,
              replaceSessionId: sessionId,
              error: err,
            });
          } else if (savedReq) {
            setAuthFlow({
              kind: "ssh",
              req: savedReq,
              replaceSessionId: sessionId,
              error: err,
            });
          }
        } else if (attempt < RECONNECT_BACKOFF_SECS.length) {
          const nextAttempt = attempt + 1;
          setReconnectBySession((prev) => {
            if (!prev[sessionId]) return prev;
            return {
              ...prev,
              [sessionId]: {
                attempt: nextAttempt,
                maxAttempts: RECONNECT_BACKOFF_SECS.length,
                secondsLeft: RECONNECT_BACKOFF_SECS[nextAttempt - 1],
                retrying: false,
                exhausted: false,
              },
            };
          });
        } else {
          setReconnectBySession((prev) => {
            const cur = prev[sessionId];
            if (!cur) return prev;
            return {
              ...prev,
              [sessionId]: { ...cur, retrying: false, exhausted: true, secondsLeft: 0 },
            };
          });
        }
      } finally {
        setReconnectPhaseBySession((prev) => omitKey(prev, sessionId));
        setReconnectStartedAtBySession((prev) => omitKey(prev, sessionId));
      }
    },
    [cancelAutoReconnect, makeDesktopFrameHandler, refreshBootstrap],
  );

  const attemptAutoReconnectRef = useRef(attemptAutoReconnect);
  attemptAutoReconnectRef.current = attemptAutoReconnect;

  const hasPendingReconnects = Object.keys(reconnectBySession).length > 0;

  useEffect(() => {
    if (!hasPendingReconnects) return;
    const timer = window.setInterval(() => {
      const current = reconnectRef.current;
      const ready: Array<[string, number]> = [];
      let changed = false;
      const next: Record<string, ReconnectState> = { ...current };
      for (const [sid, st] of Object.entries(current)) {
        if (st.retrying || st.exhausted) continue;
        changed = true;
        if (st.secondsLeft <= 1) {
          next[sid] = { ...st, secondsLeft: 0, retrying: true };
          ready.push([sid, st.attempt]);
        } else {
          next[sid] = { ...st, secondsLeft: st.secondsLeft - 1 };
        }
      }
      if (changed) {
        reconnectRef.current = next;
        setReconnectBySession(next);
      }
      for (const [sid, attempt] of ready) {
        void attemptAutoReconnectRef.current(sid, attempt);
      }
    }, 1000);
    return () => window.clearInterval(timer);
  }, [hasPendingReconnects]);

  useEffect(() => {
    const onOnline = () => {
      for (const [sid, st] of Object.entries(reconnectRef.current)) {
        if (!st.retrying) {
          void attemptAutoReconnectRef.current(sid, st.exhausted ? 1 : st.attempt);
        }
      }
    };
    window.addEventListener("online", onOnline);
    return () => window.removeEventListener("online", onOnline);
  }, []);

  useEffect(() => {
    if (!splitSecondId) setBroadcastMode(false);
  }, [splitSecondId]);

  const handleRunSnippet = useCallback(
    (cmd: string, execute: boolean) => {
      const payload = execute ? `${cmd}\r` : cmd;
      if (broadcastMode && splitSecondId && activeSession) {
        const targets = [activeSession.session_id, splitSecondId];
        for (const tid of targets) {
          if (!exitedIds.has(tid)) {
            void terminalWrite(tid, payload);
          }
        }
        controllersRef.current.get(focusedPaneId || activeSession.session_id)?.focus();
        return;
      }
      const targetId = focusedPaneId || activeSession?.session_id;
      if (!targetId) return;
      void terminalWrite(targetId, payload);
      controllersRef.current.get(targetId)?.focus();
    },
    [broadcastMode, splitSecondId, activeSession, exitedIds, focusedPaneId],
  );

  const handleToggleSplit = useCallback(async () => {
    if (isDesktopSession(activeSession)) return;
    if (splitSecondId) {
      setSplitSecondId(null);
      setBroadcastMode(false);
      return;
    }
    const other = sessions.find((s) => s.session_id !== activeTab && !isDesktopSession(s));
    if (other) {
      setSplitSecondId(other.session_id);
    } else {
      try {
        const local = await openLocalShell(80, 30);
        setSessions((prev) => [...prev, local]);
        setSplitSecondId(local.session_id);
      } catch (err) {
        notify(parseIpcError(err).message, true);
      }
    }
  }, [activeSession, splitSecondId, sessions, activeTab, notify]);

  const handleSaveSettings = useCallback(
    async (next: BastionSettings) => {
      try {
        const saved = await saveSettings(next);
        setBoot((prev) => (prev ? { ...prev, settings: saved } : prev));
      } catch (err) {
        notify(parseIpcError(err).message, true);
      }
    },
    [notify],
  );

  const anyModalOpen =
    hostModalOpen ||
    settingsOpen ||
    paletteOpen ||
    rawSshConfigOpen ||
    peer.peerSettingsOpen ||
    peer.peerAccountOpen ||
    Boolean(
      desktopLaunch ||
        deletingHost ||
        hostKeyFlow ||
        authFlow ||
        peer.incomingApproval ||
        peer.peerPasswordPrompt,
    );

  const handleTogglePalette = useCallback(() => setPaletteOpen((v) => !v), []);
  const handleOpenPalette = useCallback(() => setPaletteOpen(true), []);
  const handleToggleSettings = useCallback(() => setSettingsOpen((v) => !v), []);
  const handleOpenSettings = useCallback(() => setSettingsOpen(true), []);
  const handleActivateHostsTab = useCallback(() => setActiveTab("hosts"), []);
  const handleSelectSessionTab = useCallback(
    (sessionId: string) => {
      setActiveTab(sessionId);
      setFocusedPaneId(sessionId);
      focusActiveTerminal(sessionId);
    },
    [focusActiveTerminal],
  );

  useAppShortcuts({
    activeTab,
    anyModalOpen,
    settings: boot?.settings,
    sessions,
    onTogglePalette: handleTogglePalette,
    onOpenPalette: handleOpenPalette,
    onToggleSettings: handleToggleSettings,
    onOpenSettings: handleOpenSettings,
    onOpenLocalShell: handleOpenLocalShell,
    onCancelPendingConnect: handleCancelPendingConnect,
    onCloseSession: handleCloseSession,
    onToggleSplit: handleToggleSplit,
    onSaveSettings: handleSaveSettings,
    onCheckUpdates: updater.handleCheckUpdates,
    onActivateHostsTab: handleActivateHostsTab,
    onSelectSessionTab: handleSelectSessionTab,
  });

  const handleConfirmDeleteHost = useCallback(async () => {
    if (!deletingHost) return;
    try {
      if (deletingHost.source === "ssh_config") {
        await deleteSshConfigHost(deletingHost.name, deletingHost.config_file);
      } else {
        await deleteHost(deletingHost.id);
      }
      await refreshBootstrap();
    } catch (err) {
      notify(parseIpcError(err).message, true);
    }
  }, [deletingHost, notify, refreshBootstrap]);

  // Stabilized callbacks for memoized HostsDashboard & SftpBrowser
  const handleNewHost = useCallback(
    (
      defaultTarget: "vault" | "ssh_config",
      defaultProtocol: "ssh" | "rdp" | "vnc" | "stream" = "ssh",
    ) => {
      setEditingHost(null);
      setHostModalTarget(defaultTarget);
      setHostModalProtocol(defaultProtocol);
      setHostModalOpen(true);
    },
    [],
  );

  const handleEditHost = useCallback((h: HostProfile) => {
    setEditingHost(h);
    setHostModalTarget(h.source === "ssh_config" ? "ssh_config" : "vault");
    setHostModalProtocol(
      h.protocol?.toLowerCase() === "stream"
        ? "stream"
        : h.protocol?.toLowerCase() === "rdp"
          ? "rdp"
          : h.protocol?.toLowerCase() === "vnc"
            ? "vnc"
            : "ssh",
    );
    setHostModalOpen(true);
  }, []);

  const handleRequestDeleteHost = useCallback((h: HostProfile) => setDeletingHost(h), []);
  const handleOpenRawSshConfig = useCallback(() => setRawSshConfigOpen(true), []);

  const handleConnectPeer = useCallback(
    async (targetPeer: DiscoveredPeer) => {
      const est = estimateDesktopSize(true);
      if (!targetPeer.is_trusted && targetPeer.has_password && !targetPeer.allow_approval) {
        openPeerPasswordPrompt(targetPeer);
        return;
      }
      await executePeerConnect({
        target_device_id: targetPeer.device_id,
        target_name: targetPeer.device_name,
        expected_pubkey_b64: targetPeer.pubkey_b64,
        lan_addrs: targetPeer.lan_addrs,
        password: null,
        request_trust: true,
        width: est.width,
        height: est.height,
      });
    },
    [executePeerConnect, openPeerPasswordPrompt],
  );

  const handleSftpCdInTerminal = useCallback(
    (dir: string) => {
      const escaped = dir.replace(/'/g, "'\\''");
      handleRunSnippet(`cd '${escaped}'`, true);
    },
    [handleRunSnippet],
  );

  const handleCloseRightDrawer = useCallback(() => {
    setRightTool("none");
    focusActiveTerminal(activeSession?.session_id);
  }, [activeSession?.session_id, focusActiveTerminal]);

  const allHosts = useMemo(
    () => [...(boot?.vault_hosts ?? []), ...(boot?.ssh_config_hosts ?? [])],
    [boot],
  );

  const activeHostIds = useMemo(() => {
    const ids = new Set<string>();
    for (const s of sessions) {
      if (s.kind === "local" || exitedIds.has(s.session_id)) continue;
      if (s.host_id) ids.add(s.host_id);
      if (s.label) ids.add(`sshcfg:${s.label}`);
    }
    return ids;
  }, [sessions, exitedIds]);

  const connectingHostIds = useMemo(() => {
    const ids = new Set<string>();
    for (const p of pendingConnects) {
      if (p.status === "connecting") ids.add(p.hostKey);
    }
    return ids;
  }, [pendingConnects]);

  const connectingSftpHostIds = useMemo(() => {
    const ids = new Set<string>();
    for (const p of pendingConnects) {
      if (p.status === "connecting" && p.openTool === "sftp") ids.add(p.hostKey);
    }
    return ids;
  }, [pendingConnects]);

  const quickConnecting = useMemo(
    () =>
      pendingConnects.some((p) => p.status === "connecting" && p.hostKey.startsWith("__quick__:")),
    [pendingConnects],
  );

  const connectingPeerIds = useMemo(
    () =>
      new Set(
        pendingConnects
          .filter((p) => p.status === "connecting" && p.hostKey.startsWith("peer:"))
          .map((p) => p.hostKey.slice(5)),
      ),
    [pendingConnects],
  );

  const focusPendingHost = useCallback((hostKey: string) => {
    const target = pendingConnectsRef.current.find(
      (p) => p.hostKey === hostKey && p.status === "connecting",
    );
    if (target) setActiveTab(target.id);
  }, []);

  const focusQuickPending = useCallback(() => {
    const target = pendingConnectsRef.current.find(
      (p) => p.status === "connecting" && p.hostKey.startsWith("__quick__:"),
    );
    if (target) setActiveTab(target.id);
  }, []);

  const sessionDotClass = (s: SessionSummary): string =>
    resolveSessionDotClass(s, connectingId, reconnectBySession, exitedIds);

  const currentTelemetry = activeSession ? telemetryBySession[activeSession.session_id] : null;
  const activeSshLinkedDesktop = useMemo(() => {
    if (!activeSession || activeSession.kind !== "ssh") return null;
    return findLinkedDesktopHost(activeSession.label, activeSession.hostname);
  }, [activeSession, findLinkedDesktopHost]);
  const activeSshDesktopReady = Boolean(
    activeSshLinkedDesktop ||
      (currentTelemetry?.desktop_protocol && currentTelemetry?.desktop_port) ||
      (currentTelemetry?.os_name && /darwin|mac/i.test(currentTelemetry.os_name)),
  );
  const sessionTunnelCount = activeSession
    ? activeTunnels.filter((t) => t.session_id === activeSession.session_id).length
    : 0;

  return (
    <div className="app-shell">
      <header className="titlebar" data-tauri-drag-region>
        <div className="tab-strip" role="tablist" aria-label="会话标签">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "hosts"}
            className={`tab-btn${activeTab === "hosts" ? " active" : ""}`}
            data-testid="tab-hosts"
            onClick={() => setActiveTab("hosts")}
          >
            <Server size={14} />
            <span className="tab-label">主机</span>
          </button>

          {sessions.map((s) => {
            const isActive = activeTab === s.session_id;
            const isReconnecting =
              connectingId === s.session_id || Boolean(reconnectBySession[s.session_id]?.retrying);
            const activateSessionTab = () => {
              setActiveTab(s.session_id);
              setFocusedPaneId(s.session_id);
              if (splitSecondId === s.session_id || isDesktopSession(s)) setSplitSecondId(null);
              if (isDesktopSession(s)) setRightTool("none");
              focusActiveTerminal(s.session_id);
            };
            return (
              <div
                key={s.session_id}
                role="tab"
                aria-selected={isActive}
                tabIndex={0}
                className={`tab-btn${isActive ? " active" : ""}${isReconnecting ? " is-connecting-tab" : ""}`}
                data-testid={`tab-session-${s.session_id}`}
                onMouseDown={(e) => e.preventDefault()}
                onClick={activateSessionTab}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    activateSessionTab();
                  }
                }}
              >
                {isReconnecting ? (
                  <Loader2 size={11} className="ui-spin tab-spinner" />
                ) : (
                  <span className={sessionDotClass(s)} />
                )}
                <span className="tab-label">{s.label}</span>
                <button
                  type="button"
                  className="tab-close"
                  title="关闭"
                  aria-label={`关闭 ${s.label}`}
                  onClick={(e) => {
                    e.stopPropagation();
                    void handleCloseSession(s.session_id);
                  }}
                >
                  <X size={12} />
                </button>
              </div>
            );
          })}

          {pendingConnects.map((p) => {
            const isActive = activeTab === p.id;
            const isConnecting = p.status === "connecting";
            return (
              <div
                key={p.id}
                role="tab"
                aria-selected={isActive}
                tabIndex={0}
                className={`tab-btn${isActive ? " active" : ""}${isConnecting ? " is-connecting-tab" : ""}`}
                data-testid={`tab-pending-${p.id}`}
                onMouseDown={(e) => e.preventDefault()}
                onClick={() => setActiveTab(p.id)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    setActiveTab(p.id);
                  }
                }}
              >
                {isConnecting ? (
                  <Loader2 size={11} className="ui-spin tab-spinner" />
                ) : (
                  <span className="tab-dot error" />
                )}
                <span className="tab-label">{p.label}</span>
                <button
                  type="button"
                  className="tab-close"
                  title={isConnecting ? "取消连接" : "关闭"}
                  aria-label={isConnecting ? `取消连接 ${p.label}` : `关闭 ${p.label}`}
                  onClick={(e) => {
                    e.stopPropagation();
                    handleCancelPendingConnect(p.id);
                  }}
                >
                  <X size={12} />
                </button>
              </div>
            );
          })}

          <Button
            variant="ghost"
            size="icon"
            title="新建本地终端 · ⌘T"
            disabled={openingLocal}
            onClick={() => void handleOpenLocalShell()}
          >
            {openingLocal ? <Loader2 size={13} className="ui-spin" /> : <Plus size={14} />}
          </Button>
          <div className="titlebar-drag-spacer" data-tauri-drag-region />
        </div>

        <div className="titlebar-actions">
          <Button
            variant="ghost"
            size="icon"
            data-testid="open-palette-btn"
            title="快速连接 · ⌘K"
            onClick={handleOpenPalette}
          >
            <Search size={14} />
          </Button>
          <span className="settings-btn-wrap">
            <Button
              variant="ghost"
              size="icon"
              data-testid="open-settings-btn"
              title={
                updater.updateInfo?.available && updater.updateInfo.version
                  ? `偏好设置 · 新版本 v${updater.updateInfo.version}`
                  : "偏好设置 · ⌘,"
              }
              onClick={handleOpenSettings}
            >
              <Settings size={14} />
            </Button>
            {updater.updateInfo?.available && <span className="update-dot" />}
          </span>
        </div>
      </header>

      <main className="main-body">
        {activeTab === "hosts" && (
          <HostsDashboard
            vaultHosts={boot?.vault_hosts ?? EMPTY_HOSTS}
            sshConfigHosts={boot?.ssh_config_hosts ?? EMPTY_HOSTS}
            activeHostIds={activeHostIds}
            connectingHostIds={connectingHostIds}
            connectingSftpHostIds={connectingSftpHostIds}
            quickConnecting={quickConnecting}
            openingLocal={openingLocal}
            onQuickConnect={handleQuickConnect}
            onFocusQuickPending={focusQuickPending}
            onConnectHost={handleConnectHost}
            onOpenDesktopForHost={handleOpenDesktopForHost}
            onFocusPendingHost={focusPendingHost}
            onOpenLocalShell={handleOpenLocalShell}
            onNewHost={handleNewHost}
            onEditHost={handleEditHost}
            onRequestDeleteHost={handleRequestDeleteHost}
            onOpenRawSshConfig={handleOpenRawSshConfig}
            peerStatus={peer.peerStatus}
            discoveredPeers={peer.discoveredPeers}
            discoveringPeers={peer.discoveringPeers}
            connectingPeerIds={connectingPeerIds}
            onRefreshPeers={peer.refreshDiscoveredPeers}
            onTogglePeerHost={peer.handleTogglePeerHost}
            onOpenPeerAccount={peer.handleOpenPeerAccount}
            onOpenPeerSettings={peer.handleOpenPeerSettings}
            onDisconnectIncomingPeers={peer.handleDisconnectIncomingPeers}
            onRequestPeerPermissions={peer.handleRequestPeerPermissions}
            onSetupLocalSigner={peer.handleSetupLocalSigner}
            onOpenPeerPrivacyPane={peer.handleOpenPeerPrivacyPane}
            onConnectPeer={handleConnectPeer}
            onConnectPeerWithPassword={peer.openPeerPasswordPrompt}
          />
        )}

        {activePending && (
          <div className="connect-stage" data-testid="connect-stage">
            <div className="connect-card">
              <div className="connect-icon-wrap">
                {activePending.status === "connecting" && (
                  <>
                    <span className="connect-halo-ring" />
                    <span className="connect-halo-ring is-delayed" />
                  </>
                )}
                <div
                  className={`connect-icon-ring${activePending.status === "error" ? " is-error" : ""}`}
                >
                  {activePending.status === "error" ? (
                    <AlertCircle size={22} />
                  ) : (
                    <Loader2 size={22} className="ui-spin" />
                  )}
                </div>
              </div>

              <div className="connect-card-title">{activePending.label}</div>
              {(() => {
                const defPort =
                  activePending.protocol === "rdp"
                    ? 3389
                    : activePending.protocol === "vnc"
                      ? 5900
                      : 22;
                const endpoint = `${activePending.username ? `${activePending.username}@` : ""}${activePending.hostname}${
                  activePending.port !== defPort ? `:${activePending.port}` : ""
                }`;
                if (endpoint === activePending.label && !activePending.proxyJump) return null;
                return (
                  <div className="connect-card-endpoint mono">
                    {endpoint !== activePending.label ? endpoint : ""}
                    {activePending.proxyJump
                      ? `${endpoint !== activePending.label ? " · " : ""}↳ ${activePending.proxyJump}`
                      : ""}
                  </div>
                );
              })()}

              {activePending.status === "connecting" ? (
                <>
                  {(() => {
                    const isDesktopPending = activePending.protocol !== "ssh";
                    const steps = connectStepsFor(
                      Boolean(activePending.proxyJump),
                      isDesktopPending,
                    );
                    const curIdx = connectStepIndex(activePending.phase);
                    return (
                      <>
                        <div className="connect-steps" data-testid="connect-steps">
                          {steps.map((st, idx) => {
                            const done = idx < curIdx;
                            const active = idx === curIdx;
                            return (
                              <div
                                key={st.key}
                                className={`connect-step${done ? " is-done" : active ? " is-active" : ""}`}
                              >
                                <span className="connect-step-node">
                                  {done ? (
                                    <Check size={9} />
                                  ) : (
                                    <span className="connect-step-dot" />
                                  )}
                                </span>
                                <span className="connect-step-label">{st.label}</span>
                              </div>
                            );
                          })}
                        </div>
                        <div className="connect-progress-track">
                          <div className="connect-progress-bar" />
                        </div>
                        <div className="connect-card-status mono" data-testid="connect-phase-status">
                          {activePending.phaseDetail
                            ? activePending.phaseDetail
                            : formatConnectPhase(activePending.phase, isDesktopPending)}
                          <ElapsedTimer startedAt={activePending.startedAt} />
                        </div>
                      </>
                    );
                  })()}
                  <div className="connect-card-actions">
                    <Button
                      variant="secondary"
                      data-testid="cancel-connect-btn"
                      onClick={() => handleCancelPendingConnect(activePending.id)}
                    >
                      取消
                    </Button>
                  </div>
                </>
              ) : (
                <>
                  <div className="connect-error-text" data-testid="connect-error-text">
                    {activePending.errorMessage || "连接失败"}
                  </div>
                  <div className="connect-card-actions">
                    <Button
                      variant="secondary"
                      onClick={() => handleCancelPendingConnect(activePending.id)}
                    >
                      返回
                    </Button>
                    <Button
                      variant="primary"
                      data-testid="retry-connect-btn"
                      onClick={() => {
                        if (activePending.peerReq) {
                          void executePeerConnect(activePending.peerReq, activePending.id);
                        } else if (activePending.desktopReq) {
                          void executeDesktopConnect(
                            activePending.desktopReq,
                            false,
                            undefined,
                            activePending.hostKey,
                            activePending.id,
                          );
                        } else if (activePending.req) {
                          void executeConnect(
                            activePending.req,
                            activePending.openTool,
                            false,
                            undefined,
                            activePending.hostKey,
                            activePending.id,
                          );
                        }
                      }}
                    >
                      <RotateCw size={13} />
                      重试
                    </Button>
                  </div>
                </>
              )}
            </div>
          </div>
        )}

        {sessions.length > 0 && (
          <div
            className="workspace-pane"
            style={{ display: activeTab === "hosts" || Boolean(activePending) ? "none" : "flex" }}
          >
            {activeSession && (
              <div className="session-toolbar">
                <div className="session-toolbar-left">
                  <span className={sessionDotClass(activeSession)} />
                  {isDesktopSession(activeSession) && (
                    <span className={`host-proto-pill mono is-${activeSession.kind}`}>
                      {activeSession.kind === "stream"
                        ? "视频流"
                        : activeSession.kind.toUpperCase()}
                    </span>
                  )}
                  <span className="session-toolbar-title">{activeSession.label}</span>
                  {activeSession.kind === "ssh" && (
                    <span className="session-toolbar-endpoint mono">
                      {activeSession.username}@{activeSession.hostname}
                      {activeSession.port !== 22 ? `:${activeSession.port}` : ""}
                    </span>
                  )}
                  {isDesktopSession(activeSession) && (
                    <span
                      className="session-toolbar-endpoint mono"
                      data-testid="desktop-toolbar-meta"
                    >
                      {activeSession.username ? `${activeSession.username}@` : ""}
                      {activeSession.hostname}
                      {activeSession.port > 0 &&
                      activeSession.port !==
                        (activeSession.kind === "stream"
                          ? 22
                          : activeSession.kind === "rdp"
                            ? 3389
                            : 5900)
                        ? `:${activeSession.port}`
                        : ""}
                      {(() => {
                        const res = desktop.desktopResBySession[activeSession.session_id];
                        const w = res?.width ?? activeSession.desktop_width;
                        const h = res?.height ?? activeSession.desktop_height;
                        return w && h ? ` · ${w}×${h}` : "";
                      })()}
                    </span>
                  )}
                </div>

                <div className="session-toolbar-right">
                  {isDesktopSession(activeSession) ? (
                    <>
                      <Button
                        variant="ghost"
                        size="sm"
                        active={
                          (desktop.desktopScaleBySession[activeSession.session_id] ?? "fit") ===
                          "actual"
                        }
                        data-testid="desktop-scale-toggle"
                        onMouseDown={(e) => e.preventDefault()}
                        onClick={() => {
                          desktop.toggleDesktopScale(activeSession.session_id);
                          focusActiveTerminal(activeSession.session_id);
                        }}
                      >
                        {(desktop.desktopScaleBySession[activeSession.session_id] ?? "fit") ===
                        "fit" ? (
                          <>
                            <Minimize2 size={13} />
                            自适应
                          </>
                        ) : (
                          <>
                            <Maximize2 size={13} />
                            1:1
                          </>
                        )}
                      </Button>
                      {activeSession.kind !== "stream" && (
                        <Button
                          variant="ghost"
                          size="sm"
                          data-testid="desktop-cad-btn"
                          disabled={
                            Boolean(desktop.desktopViewOnlyBySession[activeSession.session_id]) ||
                            exitedIds.has(activeSession.session_id)
                          }
                          onMouseDown={(e) => e.preventDefault()}
                          onClick={() => {
                            desktop.sendCtrlAltDel(activeSession.session_id);
                            focusActiveTerminal(activeSession.session_id);
                          }}
                        >
                          <Keyboard size={13} />
                          Ctrl+Alt+Del
                        </Button>
                      )}
                      <Button
                        variant="ghost"
                        size="sm"
                        data-testid="desktop-paste-btn"
                        title="粘贴剪贴板文本"
                        disabled={
                          Boolean(desktop.desktopViewOnlyBySession[activeSession.session_id]) ||
                          exitedIds.has(activeSession.session_id)
                        }
                        onMouseDown={(e) => e.preventDefault()}
                        onClick={() => {
                          desktop.pasteDesktopClipboard(activeSession.session_id);
                          focusActiveTerminal(activeSession.session_id);
                        }}
                      >
                        <ClipboardPaste size={13} />
                        粘贴
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        active={Boolean(desktop.desktopViewOnlyBySession[activeSession.session_id])}
                        data-testid="desktop-viewonly-btn"
                        onMouseDown={(e) => e.preventDefault()}
                        onClick={() => {
                          desktop.toggleDesktopViewOnly(activeSession.session_id);
                          focusActiveTerminal(activeSession.session_id);
                        }}
                      >
                        <Eye size={13} />
                        仅查看
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        data-testid="desktop-fullscreen-btn"
                        onMouseDown={(e) => e.preventDefault()}
                        onClick={() => desktop.requestDesktopFullscreen(activeSession.session_id)}
                      >
                        <Maximize2 size={13} />
                        全屏
                      </Button>

                      <span className="toolbar-sep" />

                      {exitedIds.has(activeSession.session_id) &&
                        !reconnectBySession[activeSession.session_id] && (
                          <Button
                            variant="primary"
                            size="sm"
                            data-testid="reconnect-session-btn"
                            disabled={connectingId === activeSession.session_id}
                            onMouseDown={(e) => e.preventDefault()}
                            onClick={() => void handleReconnectSession(activeSession.session_id)}
                          >
                            <RotateCw
                              size={13}
                              className={
                                connectingId === activeSession.session_id ? "ui-spin" : undefined
                              }
                            />
                            {connectingId === activeSession.session_id ? "重连中" : "重连"}
                          </Button>
                        )}
                      <Button
                        variant="ghost"
                        size="sm"
                        className="toolbar-disconnect-btn"
                        onMouseDown={(e) => e.preventDefault()}
                        onClick={() => void handleCloseSession(activeSession.session_id)}
                      >
                        <Unplug size={13} />
                        断开
                      </Button>
                    </>
                  ) : (
                    <>
                      <Button
                        variant="ghost"
                        size="sm"
                        title="查找 · ⌘F"
                        onMouseDown={(e) => e.preventDefault()}
                        onClick={() =>
                          controllersRef.current.get(activeSession.session_id)?.openSearch()
                        }
                      >
                        <Search size={13} />
                        查找
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        active={Boolean(splitSecondId)}
                        data-testid="toggle-split-btn"
                        title="分屏 · ⌘D"
                        onMouseDown={(e) => e.preventDefault()}
                        onClick={() => {
                          void handleToggleSplit();
                          focusActiveTerminal(activeSession.session_id);
                        }}
                      >
                        <Columns2 size={13} />
                        分屏
                      </Button>
                      {splitSecondId && (
                        <Button
                          variant="ghost"
                          size="sm"
                          active={broadcastMode}
                          data-testid="toggle-broadcast-btn"
                          title="向两个分屏同步输入"
                          onMouseDown={(e) => e.preventDefault()}
                          onClick={() => {
                            setBroadcastMode((v) => !v);
                            focusActiveTerminal(activeSession.session_id);
                          }}
                        >
                          <Radio size={13} />
                          广播
                        </Button>
                      )}

                      <span className="toolbar-sep" />

                      <div className="toolbar-drawer-group">
                        {activeSession.kind === "ssh" && (
                          <>
                            <Button
                              variant="ghost"
                              size="sm"
                              data-testid="toggle-desktop-btn"
                              title={
                                currentTelemetry?.desktop_protocol && currentTelemetry?.desktop_port
                                  ? `打开远程桌面 · ${currentTelemetry.desktop_protocol.toUpperCase()} :${currentTelemetry.desktop_port}`
                                  : activeSshLinkedDesktop
                                    ? `打开远程桌面 · ${activeSshLinkedDesktop.name}`
                                    : "打开远程桌面"
                              }
                              onMouseDown={(e) => e.preventDefault()}
                              onClick={() => void handleOpenDesktopFromSshSession(activeSession)}
                            >
                              <Monitor size={13} />
                              桌面
                              {activeSshDesktopReady && (
                                <span
                                  className="desktop-ready-dot"
                                  data-testid="desktop-ready-dot"
                                />
                              )}
                            </Button>
                            <Button
                              variant="ghost"
                              size="sm"
                              active={rightTool === "sftp"}
                              data-testid="toggle-sftp-btn"
                              onMouseDown={(e) => e.preventDefault()}
                              onClick={() => {
                                setRightTool((t) => (t === "sftp" ? "none" : "sftp"));
                                focusActiveTerminal(activeSession.session_id);
                              }}
                            >
                              <FolderOpen size={13} />
                              SFTP
                            </Button>
                            <Button
                              variant="ghost"
                              size="sm"
                              active={rightTool === "tunnels"}
                              data-testid="toggle-tunnels-btn"
                              onMouseDown={(e) => e.preventDefault()}
                              onClick={() => {
                                setRightTool((t) => (t === "tunnels" ? "none" : "tunnels"));
                                focusActiveTerminal(activeSession.session_id);
                              }}
                            >
                              <ArrowLeftRight size={13} />
                              端口转发{sessionTunnelCount > 0 ? ` · ${sessionTunnelCount}` : ""}
                            </Button>
                          </>
                        )}
                        <Button
                          variant="ghost"
                          size="sm"
                          active={rightTool === "snippets"}
                          data-testid="toggle-snippets-btn"
                          onMouseDown={(e) => e.preventDefault()}
                          onClick={() => {
                            setRightTool((t) => (t === "snippets" ? "none" : "snippets"));
                            focusActiveTerminal(activeSession.session_id);
                          }}
                        >
                          <Code2 size={13} />
                          命令片段
                        </Button>
                      </div>

                      <span className="toolbar-sep" />

                      {activeSession.kind === "ssh" &&
                        exitedIds.has(activeSession.session_id) &&
                        !reconnectBySession[activeSession.session_id] && (
                          <Button
                            variant="primary"
                            size="sm"
                            data-testid="reconnect-session-btn"
                            disabled={connectingId === activeSession.session_id}
                            onMouseDown={(e) => e.preventDefault()}
                            onClick={() => void handleReconnectSession(activeSession.session_id)}
                          >
                            <RotateCw
                              size={13}
                              className={
                                connectingId === activeSession.session_id ? "ui-spin" : undefined
                              }
                            />
                            {connectingId === activeSession.session_id ? "重连中" : "重连"}
                          </Button>
                        )}
                      <Button
                        variant="ghost"
                        size="sm"
                        className="toolbar-disconnect-btn"
                        onMouseDown={(e) => e.preventDefault()}
                        onClick={() => void handleCloseSession(activeSession.session_id)}
                      >
                        <Unplug size={13} />
                        断开
                      </Button>
                    </>
                  )}
                </div>
              </div>
            )}

            {activeSession && reconnectBySession[activeSession.session_id] && (
              <div className="reconnect-strip" data-testid="reconnect-strip">
                <span className="reconnect-strip-label">
                  <WifiOff size={12} />
                  <span>
                    {reconnectBySession[activeSession.session_id].retrying
                      ? `正在重连 · ${reconnectBySession[activeSession.session_id].attempt}/${reconnectBySession[activeSession.session_id].maxAttempts}`
                      : reconnectBySession[activeSession.session_id].exhausted
                        ? "连接已中断"
                        : `连接已中断 · ${reconnectBySession[activeSession.session_id].secondsLeft}s 后重连 · ${reconnectBySession[activeSession.session_id].attempt}/${reconnectBySession[activeSession.session_id].maxAttempts}`}
                  </span>
                </span>
                <div className="reconnect-strip-actions">
                  {!reconnectBySession[activeSession.session_id].retrying && (
                    <Button
                      variant="secondary"
                      size="sm"
                      data-testid="reconnect-now-btn"
                      onMouseDown={(e) => e.preventDefault()}
                      onClick={() => void handleReconnectSession(activeSession.session_id)}
                    >
                      <RotateCw size={12} />
                      立即重连
                    </Button>
                  )}
                  <Button
                    variant="ghost"
                    size="sm"
                    data-testid="reconnect-cancel-btn"
                    onMouseDown={(e) => e.preventDefault()}
                    onClick={() => cancelAutoReconnect(activeSession.session_id)}
                  >
                    取消
                  </Button>
                </div>
              </div>
            )}

            {broadcastMode && splitSecondId && (
              <div className="broadcast-strip" data-testid="broadcast-strip">
                <span className="broadcast-strip-label">
                  <Radio size={12} />
                  <span>广播输入 · 2 窗格</span>
                </span>
                <Button
                  variant="ghost"
                  size="sm"
                  data-testid="broadcast-close-btn"
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => {
                    setBroadcastMode(false);
                    focusActiveTerminal();
                  }}
                >
                  关闭
                </Button>
              </div>
            )}

            <div
              ref={sessionBodyRef}
              className="session-body"
              style={{ ["--drawer-width" as string]: `${drawerWidth}px` }}
            >
              <div
                className="terminal-area"
                style={
                  splitSecondId && activeSession
                    ? {
                        display: "grid",
                        gridTemplateColumns: "1fr 1fr",
                        gap: 1,
                        background: "var(--border)",
                      }
                    : undefined
                }
              >
                {sessions.map((s) => {
                  const isPrimary = activeTab === s.session_id;
                  const isSecondary = splitSecondId === s.session_id && activeTab !== s.session_id;
                  const isVis = activeTab !== "hosts" && (isPrimary || isSecondary);
                  const isSplitFocused = Boolean(splitSecondId) && focusedPaneId === s.session_id;
                  return (
                    <div
                      key={s.session_id}
                      className="terminal-pane-slot"
                      style={{
                        display: isVis ? "flex" : "none",
                        order: isPrimary ? 1 : 2,
                      }}
                    >
                      {splitSecondId && isVis && (
                        <div
                          className={`split-pane-header${isSplitFocused ? " is-focused" : ""}${broadcastMode ? " is-broadcast" : ""}`}
                          onMouseDown={(e) => {
                            e.preventDefault();
                            setFocusedPaneId(s.session_id);
                            focusActiveTerminal(s.session_id);
                          }}
                        >
                          <span className="split-pane-meta">
                            <span className={sessionDotClass(s)} />
                            <span className="split-pane-title">{s.label}</span>
                            {s.kind === "ssh" && (
                              <span className="split-pane-endpoint mono">
                                {s.username}@{s.hostname}
                              </span>
                            )}
                          </span>
                          {isSecondary && (
                            <button
                              type="button"
                              className="split-pane-close"
                              title="退出分屏"
                              onClick={(e) => {
                                e.stopPropagation();
                                setSplitSecondId(null);
                              }}
                            >
                              <X size={11} />
                            </button>
                          )}
                        </div>
                      )}
                      <div className="terminal-pane-body">
                        <Suspense fallback={null}>
                          {isDesktopSession(s) ? (
                            <RemoteDesktopPane
                              sessionId={s.session_id}
                              protocol={s.kind}
                              initialWidth={s.desktop_width}
                              initialHeight={s.desktop_height}
                              visible={isVis}
                              scaleMode={desktop.desktopScaleBySession[s.session_id] ?? "fit"}
                              viewOnly={Boolean(desktop.desktopViewOnlyBySession[s.session_id])}
                              exited={exitedIds.has(s.session_id)}
                              exitReason={exitReasonBySession[s.session_id] ?? null}
                              onReconnect={() => void handleReconnectSession(s.session_id)}
                              onResolutionChange={(width, height) =>
                                desktop.recordDesktopResolution(s.session_id, width, height)
                              }
                              onFocus={() => setFocusedPaneId(s.session_id)}
                              registerController={desktop.registerDesktopController}
                            />
                          ) : (
                            <TerminalPane
                              sessionId={s.session_id}
                              settings={boot?.settings ?? DEFAULT_SETTINGS}
                              visible={isVis}
                              autoFocusOnVisible={!splitSecondId || focusedPaneId === s.session_id}
                              focusedSplit={isSplitFocused}
                              broadcastActive={Boolean(broadcastMode && splitSecondId && isVis)}
                              onFocus={() => setFocusedPaneId(s.session_id)}
                              onUserInput={markUserInput}
                              onBroadcastInput={
                                broadcastMode && splitSecondId && activeSession && isVis
                                  ? (data) => {
                                      const siblingId =
                                        s.session_id === activeSession.session_id
                                          ? splitSecondId
                                          : activeSession.session_id;
                                      if (
                                        siblingId &&
                                        siblingId !== s.session_id &&
                                        !exitedIds.has(siblingId)
                                      ) {
                                        controllersRef.current.get(siblingId)?.writeInput(data);
                                      }
                                    }
                                  : undefined
                              }
                              onOpenSftp={
                                s.kind === "ssh" ? () => setRightTool("sftp") : undefined
                              }
                              registerController={registerController}
                            />
                          )}
                        </Suspense>
                      </div>
                    </div>
                  );
                })}
                {activeSession &&
                  (connectingId === activeSession.session_id ||
                    Boolean(reconnectBySession[activeSession.session_id]?.retrying)) && (
                    <div className="reconnect-overlay" data-testid="reconnect-overlay">
                      <div className="reconnect-overlay-card">
                        <div className="connect-icon-wrap is-compact">
                          <span className="connect-halo-ring" />
                          <div className="connect-icon-ring is-compact">
                            <Loader2 size={18} className="ui-spin" />
                          </div>
                        </div>
                        <div className="connect-card-title">{activeSession.label}</div>
                        <div className="connect-progress-track">
                          <div className="connect-progress-bar" />
                        </div>
                        <div className="connect-card-status mono">
                          {formatConnectPhase(
                            reconnectPhaseBySession[activeSession.session_id],
                            isDesktopSession(activeSession),
                          )}
                          {reconnectStartedAtBySession[activeSession.session_id] != null && (
                            <ElapsedTimer
                              startedAt={reconnectStartedAtBySession[activeSession.session_id]}
                            />
                          )}
                        </div>
                        {connectingId === activeSession.session_id && (
                          <div className="connect-card-actions">
                            <Button
                              variant="secondary"
                              size="sm"
                              onClick={() => handleCancelReconnect(activeSession.session_id)}
                            >
                              取消
                            </Button>
                          </div>
                        )}
                      </div>
                    </div>
                  )}
              </div>

              {activeSession &&
                !isDesktopSession(activeSession) &&
                (rightTool === "snippets" ||
                  (activeSession.kind === "ssh" &&
                    (rightTool === "sftp" || rightTool === "tunnels"))) && (
                  <div
                    className={`drawer-resizer${resizingDrawer ? " is-dragging" : ""}`}
                    onMouseDown={startDrawerResize}
                  />
                )}

              {activeSession && rightTool === "sftp" && activeSession.kind === "ssh" && (
                <Suspense fallback={null}>
                  <SftpBrowser
                    key={activeSession.session_id}
                    sessionId={activeSession.session_id}
                    progress={sftpProgress}
                    onCdInTerminal={handleSftpCdInTerminal}
                    onNotify={notify}
                    onClose={handleCloseRightDrawer}
                  />
                </Suspense>
              )}

              {activeSession && rightTool === "tunnels" && activeSession.kind === "ssh" && (
                <Suspense fallback={null}>
                  <TunnelsPanel
                    sessionId={activeSession.session_id}
                    hostId={activeSession.host_id}
                    savedTunnels={boot?.tunnels ?? []}
                    activeTunnels={activeTunnels}
                    onRefresh={refreshBootstrap}
                    onNotify={notify}
                    onClose={handleCloseRightDrawer}
                  />
                </Suspense>
              )}

              {activeSession && !isDesktopSession(activeSession) && rightTool === "snippets" && (
                <Suspense fallback={null}>
                  <SnippetsDrawer
                    snippets={boot?.snippets ?? []}
                    onRunSnippet={handleRunSnippet}
                    onRefresh={refreshBootstrap}
                    onNotify={notify}
                    onClose={handleCloseRightDrawer}
                  />
                </Suspense>
              )}
            </div>

            {activeSession && activeSession.kind === "ssh" && currentTelemetry?.available && (
              <footer className="telemetry-bar mono" data-testid="telemetry-bar">
                <div className="telemetry-left">
                  {currentTelemetry.cpu_percent != null && (
                    <span className="telemetry-metric">
                      <span>CPU {currentTelemetry.cpu_percent.toFixed(1)}%</span>
                      <span className="telemetry-meter">
                        <span
                          className={`telemetry-meter-fill${metricLevelClass(currentTelemetry.cpu_percent)}`}
                          style={{
                            width: `${Math.min(100, Math.max(4, currentTelemetry.cpu_percent))}%`,
                          }}
                        />
                      </span>
                    </span>
                  )}
                  {currentTelemetry.mem_used_mb != null && currentTelemetry.mem_total_mb != null && (
                    <>
                      {currentTelemetry.cpu_percent != null && (
                        <span className="telemetry-sep"> · </span>
                      )}
                      <span className="telemetry-metric">
                        内存 {(currentTelemetry.mem_used_mb / 1024).toFixed(1)} /{" "}
                        {(currentTelemetry.mem_total_mb / 1024).toFixed(0)} GB
                      </span>
                    </>
                  )}
                  {currentTelemetry.disk_used_pct != null && (
                    <>
                      {(currentTelemetry.cpu_percent != null ||
                        currentTelemetry.mem_used_mb != null) && (
                        <span className="telemetry-sep"> · </span>
                      )}
                      <span className="telemetry-metric">
                        <span>磁盘 {currentTelemetry.disk_used_pct}%</span>
                        <span className="telemetry-meter">
                          <span
                            className={`telemetry-meter-fill${metricLevelClass(currentTelemetry.disk_used_pct)}`}
                            style={{
                              width: `${Math.min(100, Math.max(4, currentTelemetry.disk_used_pct))}%`,
                            }}
                          />
                        </span>
                      </span>
                    </>
                  )}
                </div>
                <div className="telemetry-right">
                  <span
                    className={`telemetry-rtt-dot${
                      currentTelemetry.rtt_ms >= 200
                        ? " is-crit"
                        : currentTelemetry.rtt_ms >= 80
                          ? " is-warn"
                          : ""
                    }`}
                  />
                  <span>
                    {currentTelemetry.rtt_ms} ms
                    {sessionTunnelCount > 0 ? ` · ${sessionTunnelCount} 隧道` : ""}
                  </span>
                </div>
              </footer>
            )}
          </div>
        )}
      </main>

      {hostModalOpen && (
        <Suspense fallback={null}>
          <HostModal
            initial={editingHost}
            defaultTarget={hostModalTarget}
            defaultProtocol={hostModalProtocol}
            defaultUser={boot?.default_user ?? "root"}
            localKeys={boot?.local_keys ?? []}
            existingHosts={allHosts}
            onKeysChanged={refreshBootstrap}
            onSaveVault={async (host, pw, clearPw) => {
              try {
                const saved = await upsertHost(host, pw, clearPw);
                await refreshBootstrap();
                return saved;
              } catch (err) {
                notify(parseIpcError(err).message, true);
                throw err;
              }
            }}
            onSaveSshConfig={async (input, pw, clearPw) => {
              try {
                await upsertSshConfigHost(input, pw, clearPw);
                await refreshBootstrap();
                return {
                  id: `sshcfg:${input.alias}`,
                  name: input.alias,
                  hostname: input.hostname,
                  port: input.port,
                  username: input.username,
                  auth_kind: input.identity_file ? "key" : "auto",
                  identity_file: input.identity_file ?? null,
                  proxy_jump: input.proxy_jump ?? null,
                  group: "SSH Config",
                  tags: [],
                  color: "blue",
                  startup_command: null,
                  keepalive_secs: input.keepalive_secs ?? 20,
                  forward_agent: Boolean(input.forward_agent),
                  source: "ssh_config",
                  config_file: input.config_file ?? null,
                  last_connected_at: null,
                  has_saved_password: clearPw
                    ? false
                    : Boolean(pw) || Boolean(editingHost?.has_saved_password),
                };
              } catch (err) {
                notify(parseIpcError(err).message, true);
                throw err;
              }
            }}
            onSaveAndConnect={async ({ host, transientPassword, transientPassphrase }) => {
              await handleConnectHost(host, undefined, transientPassword, transientPassphrase);
            }}
            onClose={() => setHostModalOpen(false)}
          />
        </Suspense>
      )}

      {desktopLaunch && (
        <Suspense fallback={null}>
          <DesktopLaunchModal
            sourceLabel={desktopLaunch.sourceLabel}
            sourceHostname={desktopLaunch.sourceHostname}
            sourceUsername={desktopLaunch.sourceUsername}
            tunnelJumpName={desktopLaunch.tunnelJumpName}
            defaultProtocol={desktopLaunch.defaultProtocol}
            detectedProtocol={desktopLaunch.detectedProtocol}
            detectedPort={desktopLaunch.detectedPort}
            desktopEnvAvailable={desktopLaunch.desktopEnvAvailable}
            onSubmit={async (payload) => {
              const ctx = desktopLaunch;
              setDesktopLaunch(null);
              const est = estimateDesktopSize(payload.protocol === "stream");
              const policy: HostKeyPolicy =
                boot?.settings.strict_host_key === false ? "trust_and_save" : "strict";
              const isStream = payload.protocol === "stream";
              const targetHost = isStream
                ? ctx.sourceHostname
                : payload.useSshTunnel
                  ? "127.0.0.1"
                  : ctx.sourceHostname;
              const proxyJump = isStream
                ? ctx.tunnelJumpName
                : payload.useSshTunnel
                  ? ctx.tunnelJumpName
                  : null;

              let savedHostId: string | null = null;
              if (payload.saveProfile) {
                try {
                  const existingDesktop = findLinkedDesktopHost(
                    ctx.sourceLabel,
                    ctx.sourceHostname,
                  );
                  const profile: HostProfile = {
                    id: existingDesktop?.id ?? `host-${Date.now()}`,
                    name: `${ctx.sourceLabel} · 桌面`,
                    protocol: payload.protocol,
                    hostname: targetHost,
                    port: payload.port,
                    username: payload.username,
                    auth_kind: isStream ? "auto" : "password",
                    identity_file: null,
                    proxy_jump: proxyJump,
                    group: existingDesktop?.group || "桌面主机",
                    tags: existingDesktop?.tags ?? [],
                    color: isStream ? "green" : payload.protocol === "rdp" ? "blue" : "amber",
                    startup_command: null,
                    keepalive_secs: 20,
                    forward_agent: false,
                    source: "vault",
                    config_file: null,
                    last_connected_at: existingDesktop?.last_connected_at ?? null,
                    has_saved_password: isStream
                      ? false
                      : Boolean(payload.password || existingDesktop?.has_saved_password),
                  };
                  const saved = await upsertHost(
                    profile,
                    isStream ? null : payload.password || null,
                    false,
                  );
                  savedHostId = saved.id;
                  await refreshBootstrap();
                } catch (err) {
                  notify(parseIpcError(err).message, true);
                  return;
                }
              }

              const desktopReq: DesktopConnectRequest = {
                host_id: savedHostId,
                name: `${ctx.sourceLabel} · 桌面`,
                protocol: payload.protocol,
                hostname: targetHost,
                port: payload.port,
                username: payload.username,
                password: isStream ? null : payload.password || null,
                proxy_jump: proxyJump,
                tunnel_session_id:
                  isStream || payload.useSshTunnel ? (ctx.tunnelSessionId ?? null) : null,
                width: est.width,
                height: est.height,
                host_key_policy: policy,
              };
              await executeDesktopConnect(
                desktopReq,
                Boolean(savedHostId && payload.password),
                undefined,
                savedHostId ??
                  `launch-desktop:${ctx.sourceLabel}:${payload.protocol}:${payload.port}`,
              );
            }}
            onClose={() => setDesktopLaunch(null)}
          />
        </Suspense>
      )}

      {rawSshConfigOpen && (
        <Suspense fallback={null}>
          <SshConfigEditorModal
            onSaved={refreshBootstrap}
            onNotify={notify}
            onClose={() => setRawSshConfigOpen(false)}
          />
        </Suspense>
      )}

      <ConfirmDialog
        open={Boolean(deletingHost)}
        title={deletingHost ? `删除 ${deletingHost.name}` : "删除主机"}
        detail={
          deletingHost
            ? `${deletingHost.username}@${deletingHost.hostname}${
                deletingHost.port !== 22 ? `:${deletingHost.port}` : ""
              }`
            : undefined
        }
        confirmLabel="删除"
        danger
        onConfirm={handleConfirmDeleteHost}
        onClose={() => setDeletingHost(null)}
      />

      {hostKeyFlow && (
        <HostKeyModal
          error={hostKeyFlow.error}
          onTrustAndSave={() => {
            const flow = hostKeyFlow;
            setHostKeyFlow(null);
            if (flow.kind === "desktop") {
              void executeDesktopConnect(
                { ...flow.req, host_key_policy: "trust_and_save" },
                false,
                flow.replaceSessionId,
                flow.hostKey,
                flow.pendingId,
              );
            } else {
              void executeConnect(
                { ...flow.req, host_key_policy: "trust_and_save" },
                flow.openTool,
                false,
                flow.replaceSessionId,
                flow.hostKey,
                flow.pendingId,
              );
            }
          }}
          onAcceptOnce={() => {
            const flow = hostKeyFlow;
            setHostKeyFlow(null);
            if (flow.kind === "desktop") {
              void executeDesktopConnect(
                { ...flow.req, host_key_policy: "accept_once" },
                false,
                flow.replaceSessionId,
                flow.hostKey,
                flow.pendingId,
              );
            } else {
              void executeConnect(
                { ...flow.req, host_key_policy: "accept_once" },
                flow.openTool,
                false,
                flow.replaceSessionId,
                flow.hostKey,
                flow.pendingId,
              );
            }
          }}
          onCancel={() => {
            const pid = hostKeyFlow.pendingId;
            setHostKeyFlow(null);
            if (pid) removePendingConnect(pid, "hosts");
          }}
        />
      )}

      {authFlow && (
        <AuthPromptModal
          targetLabel={authFlow.req.name || authFlow.req.hostname}
          initialUsername={authFlow.req.username}
          initialMethod={
            authFlow.kind === "ssh" && authFlow.req.auth_kind === "key" ? "key" : "password"
          }
          initialIdentityFile={authFlow.kind === "ssh" ? (authFlow.req.identity_file ?? "") : ""}
          localKeys={boot?.local_keys ?? []}
          canSaveKeychain={Boolean(authFlow.req.host_id || authFlow.req.name)}
          passwordOnly={authFlow.kind === "desktop"}
          allowEmptyUsername={
            authFlow.kind === "desktop" && authFlow.req.protocol.toLowerCase() === "vnc"
          }
          errorMessage={authFlow.error?.message}
          onKeysChanged={refreshBootstrap}
          onSubmit={(payload) => {
            const flow = authFlow;
            setAuthFlow(null);
            if (flow.kind === "desktop") {
              void executeDesktopConnect(
                {
                  ...flow.req,
                  username: payload.username,
                  password: payload.password,
                },
                payload.saveToKeychain,
                flow.replaceSessionId,
                flow.hostKey,
                flow.pendingId,
              );
            } else {
              void executeConnect(
                {
                  ...flow.req,
                  username: payload.username,
                  auth_kind: payload.method,
                  password: payload.method === "password" ? payload.password : null,
                  identity_file:
                    payload.method === "key"
                      ? payload.identityFile || flow.req.identity_file
                      : null,
                  passphrase: payload.method === "key" ? payload.passphrase || null : null,
                },
                flow.openTool,
                payload.saveToKeychain,
                flow.replaceSessionId,
                flow.hostKey,
                flow.pendingId,
              );
            }
          }}
          onCancel={() => {
            const pid = authFlow.pendingId;
            setAuthFlow(null);
            if (pid) removePendingConnect(pid, "hosts");
          }}
        />
      )}

      {paletteOpen && (
        <QuickConnectModal
          hosts={allHosts}
          sessions={sessions}
          snippets={boot?.snippets ?? []}
          activeSessionId={activeSession?.session_id ?? null}
          onSelectHost={(h) => void handleConnectHost(h)}
          onQuickConnect={(spec) => void handleQuickConnect(spec)}
          onSelectSession={(sid) => setActiveTab(sid)}
          onOpenLocalShell={() => void handleOpenLocalShell()}
          onRunSnippet={(cmd) => handleRunSnippet(cmd, true)}
          onClose={() => setPaletteOpen(false)}
        />
      )}

      {settingsOpen && boot && (
        <Suspense fallback={null}>
          <SettingsModal
            settings={boot.settings}
            localKeys={boot.local_keys}
            sshAgentAvailable={boot.ssh_agent_available}
            appVersion={updater.appVersion}
            updateInfo={updater.updateInfo}
            updateProgress={updater.updateProgress}
            checkingUpdate={updater.checkingUpdate}
            installingUpdate={updater.installingUpdate}
            updateError={updater.updateError}
            onCheckUpdates={() => updater.handleCheckUpdates(false)}
            onInstallUpdate={updater.handleInstallUpdate}
            onSave={handleSaveSettings}
            onKeysChanged={refreshBootstrap}
            onNotify={notify}
            onClose={() => setSettingsOpen(false)}
          />
        </Suspense>
      )}

      {peer.peerSettingsOpen && (
        <Suspense fallback={null}>
          <PeerSettingsModal
            open={peer.peerSettingsOpen}
            status={peer.peerStatus}
            onSave={peer.handleSavePeerConfig}
            onRevokeTrusted={peer.handleRevokeTrustedPeer}
            onCheckPermissions={peer.handleCheckPeerPermissions}
            onRequestPermissions={peer.handleRequestPeerPermissions}
            onSetupLocalSigner={peer.handleSetupLocalSigner}
            onOpenPrivacyPane={peer.handleOpenPeerPrivacyPane}
            onClose={() => peer.setPeerSettingsOpen(false)}
          />
        </Suspense>
      )}

      {peer.peerAccountOpen && (
        <Suspense fallback={null}>
          <PeerAccountModal
            open={peer.peerAccountOpen}
            status={peer.peerStatus}
            onLogin={peer.handlePeerAccountLogin}
            onRegister={peer.handlePeerAccountRegister}
            onGithubLoggedIn={peer.handlePeerGithubLoggedIn}
            onLogout={peer.handlePeerAccountLogout}
            onClose={() => peer.setPeerAccountOpen(false)}
          />
        </Suspense>
      )}

      {peer.incomingApproval && (
        <Suspense fallback={null}>
          <PeerApprovalModal
            request={peer.incomingApproval}
            onRespond={peer.handleRespondPeerApproval}
          />
        </Suspense>
      )}

      {peer.peerPasswordPrompt && (
        <Suspense fallback={null}>
          <PeerPasswordModal
            target={peer.peerPasswordPrompt}
            errorMessage={peer.peerPasswordPrompt.errorMessage}
            onSubmit={async (password, remember) => {
              const target = peer.peerPasswordPrompt;
              if (!target) return;
              peer.setPeerPasswordPrompt(null);
              const est = estimateDesktopSize(true);
              await executePeerConnect(
                {
                  target_device_id: target.deviceId,
                  target_name: target.deviceName,
                  expected_pubkey_b64: target.pubkeyB64 ?? null,
                  lan_addrs: target.lanAddrs,
                  password,
                  request_trust: remember,
                  width: est.width,
                  height: est.height,
                },
                target.pendingId,
              );
            }}
            onClose={() => {
              const pid = peer.peerPasswordPrompt?.pendingId;
              peer.setPeerPasswordPrompt(null);
              if (pid) removePendingConnect(pid, "hosts");
            }}
          />
        </Suspense>
      )}

      {toast && (
        <div className={`toast${toast.tone === "info" ? " is-info" : ""}`} data-testid="toast">
          {toast.message}
        </div>
      )}
    </div>
  );
}

export default App;
