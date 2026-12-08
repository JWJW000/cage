import {
  ArrowLeftRight,
  Code2,
  Columns2,
  FolderOpen,
  Search,
  Server,
  Settings,
  Terminal,
  Unplug,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  connectSsh,
  deleteHost,
  disconnectSession,
  getBootstrap,
  listActiveTunnels,
  openLocalShell,
  pollServerTelemetry,
  saveSettings,
  subscribeTerminalEvents,
  terminalWrite,
  upsertHost,
} from "./api";
import { HostsDashboard } from "./components/HostsDashboard";
import {
  AuthPromptModal,
  HostKeyModal,
  HostModal,
  QuickConnectModal,
  SettingsModal,
} from "./components/Modals";
import { SftpBrowser } from "./components/SftpBrowser";
import { SnippetsDrawer } from "./components/SnippetsDrawer";
import { TerminalPane, type TerminalController } from "./components/TerminalPane";
import { TunnelsPanel } from "./components/TunnelsPanel";
import {
  parseIpcError,
  type ActiveTunnelInfo,
  type BastionSettings,
  type ConnectRequest,
  type HostKeyPolicy,
  type HostProfile,
  type ServerTelemetry,
  type SessionSummary,
  type SftpTransferProgress,
  type StructuredIpcError,
  type WorkspaceBootstrap,
} from "./types";

type RightTool = "none" | "sftp" | "tunnels" | "snippets";

interface PendingConnectFlow {
  req: ConnectRequest;
  openTool?: "sftp";
  error: StructuredIpcError;
}

function parseQuickSpec(raw: string, defaultUser: string): { username: string; hostname: string; port: number } {
  const trimmed = raw.trim();
  const atIdx = trimmed.indexOf("@");
  const username = atIdx > 0 ? trimmed.slice(0, atIdx) : defaultUser;
  const hostPort = atIdx > 0 ? trimmed.slice(atIdx + 1) : trimmed;
  const colonIdx = hostPort.lastIndexOf(":");
  if (colonIdx > 0) {
    const p = Number.parseInt(hostPort.slice(colonIdx + 1), 10);
    if (!Number.isNaN(p) && p > 0 && p <= 65535) {
      return { username, hostname: hostPort.slice(0, colonIdx), port: p };
    }
  }
  return { username, hostname: hostPort, port: 22 };
}

export function App() {
  const [boot, setBoot] = useState<WorkspaceBootstrap | null>(null);
  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  const [exitedIds, setExitedIds] = useState<Set<string>>(new Set());
  const [activeTab, setActiveTab] = useState<string>("hosts");
  const [splitSecondId, setSplitSecondId] = useState<string | null>(null);
  const [focusedPaneId, setFocusedPaneId] = useState<string | null>(null);
  const [rightTool, setRightTool] = useState<RightTool>("none");
  const [activeTunnels, setActiveTunnels] = useState<ActiveTunnelInfo[]>([]);
  const [telemetryBySession, setTelemetryBySession] = useState<Record<string, ServerTelemetry>>({});
  const [sftpProgress, setSftpProgress] = useState<SftpTransferProgress | null>(null);
  const [connectingId, setConnectingId] = useState<string | null>(null);

  const [hostModalOpen, setHostModalOpen] = useState(false);
  const [editingHost, setEditingHost] = useState<HostProfile | null>(null);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [hostKeyFlow, setHostKeyFlow] = useState<PendingConnectFlow | null>(null);
  const [authFlow, setAuthFlow] = useState<PendingConnectFlow | null>(null);
  const [toast, setToast] = useState<{ msg: string; isError?: boolean } | null>(null);

  const controllersRef = useRef<Map<string, TerminalController>>(new Map());
  const [pendingChunks, setPendingChunks] = useState<Record<string, string[]>>({});
  const toastTimerRef = useRef<number | null>(null);

  const notify = useCallback((msg: string, isError = false) => {
    setToast({ msg, isError });
    if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => setToast(null), 3200);
  }, []);

  const refreshBootstrap = useCallback(async () => {
    try {
      const [b, tuns] = await Promise.all([getBootstrap(), listActiveTunnels()]);
      setBoot(b);
      setActiveTunnels(tuns);
    } catch (err) {
      notify(String(err), true);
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
      if (ctrl) controllersRef.current.set(sessionId, ctrl);
      else controllersRef.current.delete(sessionId);
    },
    [],
  );

  const flushPending = useCallback((sessionId: string) => {
    setPendingChunks((prev) => {
      if (!prev[sessionId]) return prev;
      const next = { ...prev };
      delete next[sessionId];
      return next;
    });
  }, []);

  const handleOpenLocalShell = useCallback(async () => {
    try {
      const summary = await openLocalShell(120, 32);
      setSessions((prev) => [...prev, summary]);
      setActiveTab(summary.session_id);
      setFocusedPaneId(summary.session_id);
      if (rightTool === "sftp" || rightTool === "tunnels") setRightTool("none");
    } catch (err) {
      notify(parseIpcError(err).message, true);
    }
  }, [notify, rightTool]);

  useEffect(() => {
    let cleanup: (() => void) | undefined;
    void subscribeTerminalEvents(
      (chunk) => {
        const ctrl = controllersRef.current.get(chunk.session_id);
        if (ctrl) {
          ctrl.writeBase64(chunk.data_b64);
        } else {
          setPendingChunks((prev) => ({
            ...prev,
            [chunk.session_id]: [...(prev[chunk.session_id] ?? []), chunk.data_b64],
          }));
        }
      },
      (evt) => {
        setExitedIds((prev) => new Set(prev).add(evt.session_id));
      },
      (p) => {
        setSftpProgress(p.done ? null : p);
      },
      () => {
        void handleOpenLocalShell();
      },
    ).then((fn) => {
      cleanup = fn;
    });
    return () => {
      cleanup?.();
    };
  }, [handleOpenLocalShell]);

  useEffect(() => {
    const onKeyDown = (ev: KeyboardEvent) => {
      if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "k") {
        ev.preventDefault();
        setPaletteOpen((v) => !v);
      } else if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "t") {
        ev.preventDefault();
        void handleOpenLocalShell();
      } else if ((ev.metaKey || ev.ctrlKey) && ev.key === ",") {
        ev.preventDefault();
        setSettingsOpen((v) => !v);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [handleOpenLocalShell]);

  const activeSession = useMemo(
    () => sessions.find((s) => s.session_id === activeTab) ?? null,
    [sessions, activeTab],
  );

  // Poll zero-agent server telemetry every 6s for active SSH session
  useEffect(() => {
    if (!activeSession || activeSession.kind !== "ssh" || exitedIds.has(activeSession.session_id)) {
      return;
    }
    let cancelled = false;
    const poll = async () => {
      try {
        const t = await pollServerTelemetry(activeSession.session_id);
        if (!cancelled) {
          setTelemetryBySession((prev) => ({ ...prev, [activeSession.session_id]: t }));
        }
        const tuns = await listActiveTunnels();
        if (!cancelled) setActiveTunnels(tuns);
      } catch {
        // Silently ignore transient telemetry probe error
      }
    };
    void poll();
    const timer = window.setInterval(() => void poll(), 6000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeSession, exitedIds]);

  const executeConnect = useCallback(
    async (req: ConnectRequest, openTool?: "sftp", savePasswordToKeychain = false) => {
      setConnectingId(req.host_id ?? "__quick__");
      try {
        const summary = await connectSsh(req, savePasswordToKeychain);
        setSessions((prev) => [...prev, summary]);
        setActiveTab(summary.session_id);
        setFocusedPaneId(summary.session_id);
        if (openTool === "sftp") setRightTool("sftp");
        await refreshBootstrap();
      } catch (rawErr) {
        const err = parseIpcError(rawErr);
        if (err.code === "HOST_KEY_UNKNOWN" || err.code === "HOST_KEY_MISMATCH") {
          setHostKeyFlow({ req, openTool, error: err });
        } else if (err.code === "AUTH_FAILED") {
          setAuthFlow({ req, openTool, error: err });
        } else {
          notify(err.message, true);
        }
      } finally {
        setConnectingId(null);
      }
    },
    [notify, refreshBootstrap],
  );

  const handleConnectHost = useCallback(
    async (host: HostProfile, openTool?: "sftp") => {
      const policy: HostKeyPolicy = boot?.settings.strict_host_key === false ? "trust_and_save" : "strict";
      const req: ConnectRequest = {
        host_id: host.source === "vault" ? host.id : null,
        name: host.name,
        hostname: host.hostname,
        port: host.port,
        username: host.username,
        auth_kind: host.auth_kind,
        identity_file: host.identity_file ?? null,
        proxy_jump: host.proxy_jump ?? null,
        keepalive_secs: host.keepalive_secs || boot?.settings.default_keepalive_secs || 20,
        cols: 120,
        rows: 32,
        startup_command: host.startup_command ?? null,
        host_key_policy: policy,
      };
      await executeConnect(req, openTool);
    },
    [boot?.settings, executeConnect],
  );

  const handleQuickConnect = useCallback(
    async (spec: string) => {
      const allHosts = [...(boot?.vault_hosts ?? []), ...(boot?.ssh_config_hosts ?? [])];
      const match = allHosts.find((h) => h.name === spec.trim());
      if (match) {
        await handleConnectHost(match);
        return;
      }
      const parsed = parseQuickSpec(spec, boot?.default_user ?? "root");
      const policy: HostKeyPolicy = boot?.settings.strict_host_key === false ? "trust_and_save" : "strict";
      const req: ConnectRequest = {
        hostname: parsed.hostname,
        port: parsed.port,
        username: parsed.username,
        auth_kind: "auto",
        keepalive_secs: boot?.settings.default_keepalive_secs || 20,
        cols: 120,
        rows: 32,
        host_key_policy: policy,
      };
      await executeConnect(req);
    },
    [boot, executeConnect, handleConnectHost],
  );

  const handleCloseSession = useCallback(
    async (sessionId: string) => {
      try {
        await disconnectSession(sessionId);
      } catch {
        // Ignore already closed
      }
      setSessions((prev) => {
        const next = prev.filter((s) => s.session_id !== sessionId);
        if (activeTab === sessionId) {
          setActiveTab(next.length > 0 ? next[next.length - 1].session_id : "hosts");
        }
        return next;
      });
      if (splitSecondId === sessionId) setSplitSecondId(null);
      setExitedIds((prev) => {
        const next = new Set(prev);
        next.delete(sessionId);
        return next;
      });
      await refreshBootstrap();
    },
    [activeTab, splitSecondId, refreshBootstrap],
  );

  const handleRunSnippet = useCallback(
    (cmd: string, execute: boolean) => {
      const targetId = focusedPaneId || activeSession?.session_id;
      if (!targetId) return;
      void terminalWrite(targetId, execute ? `${cmd}\r` : cmd);
      controllersRef.current.get(targetId)?.focus();
    },
    [focusedPaneId, activeSession],
  );

  const handleToggleSplit = useCallback(async () => {
    if (splitSecondId) {
      setSplitSecondId(null);
      return;
    }
    const other = sessions.find((s) => s.session_id !== activeTab);
    if (other) {
      setSplitSecondId(other.session_id);
    } else {
      const local = await openLocalShell(80, 30);
      setSessions((prev) => [...prev, local]);
      setSplitSecondId(local.session_id);
    }
  }, [splitSecondId, sessions, activeTab]);

  const handleSaveSettings = useCallback(
    async (next: BastionSettings) => {
      const saved = await saveSettings(next);
      setBoot((prev) => (prev ? { ...prev, settings: saved } : prev));
    },
    [],
  );

  const allHosts = useMemo(
    () => [...(boot?.vault_hosts ?? []), ...(boot?.ssh_config_hosts ?? [])],
    [boot],
  );

  const currentTelemetry = activeSession ? telemetryBySession[activeSession.session_id] : null;
  const sessionTunnelCount = activeSession
    ? activeTunnels.filter((t) => t.session_id === activeSession.session_id).length
    : 0;

  return (
    <div className="app-shell">
      <header className="titlebar" data-tauri-drag-region>
        <div className="tab-strip">
          <button
            className={`tab-btn${activeTab === "hosts" ? " active" : ""}`}
            data-testid="tab-hosts"
            onClick={() => setActiveTab("hosts")}
          >
            <Server size={14} />
            <span className="tab-label">主机</span>
          </button>

          {sessions.map((s) => {
            const isExited = exitedIds.has(s.session_id);
            const isActive = activeTab === s.session_id;
            return (
              <div
                key={s.session_id}
                role="tab"
                tabIndex={0}
                className={`tab-btn${isActive ? " active" : ""}`}
                data-testid={`tab-session-${s.session_id}`}
                onClick={() => {
                  setActiveTab(s.session_id);
                  setFocusedPaneId(s.session_id);
                  if (splitSecondId === s.session_id) setSplitSecondId(null);
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") setActiveTab(s.session_id);
                }}
              >
                <span
                  className={`tab-dot${isExited ? " exited" : s.kind === "local" ? " local" : ""}`}
                />
                <span className="tab-label">{s.label}</span>
                <button
                  className="tab-close"
                  title="关闭会话"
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
        </div>

        <div className="titlebar-actions">
          <button
            className="btn btn-ghost btn-sm"
            title="新建本地终端 (⌘T)"
            onClick={() => void handleOpenLocalShell()}
          >
            <Terminal size={13} />
            本地终端
          </button>
          <button
            className="btn btn-ghost btn-sm mono"
            data-testid="open-palette-btn"
            title="快速连接 (⌘K)"
            onClick={() => setPaletteOpen(true)}
          >
            <Search size={13} />
            ⌘K
          </button>
          <button
            className="btn btn-ghost btn-icon btn-sm"
            data-testid="open-settings-btn"
            title="偏好设置 (⌘,)"
            onClick={() => setSettingsOpen(true)}
          >
            <Settings size={14} />
          </button>
        </div>
      </header>

      <main className="main-body">
        {activeTab === "hosts" && (
          <HostsDashboard
            vaultHosts={boot?.vault_hosts ?? []}
            sshConfigHosts={boot?.ssh_config_hosts ?? []}
            connectingId={connectingId}
            onQuickConnect={handleQuickConnect}
            onConnectHost={handleConnectHost}
            onOpenLocalShell={handleOpenLocalShell}
            onNewHost={() => {
              setEditingHost(null);
              setHostModalOpen(true);
            }}
            onEditHost={(h) => {
              setEditingHost(h);
              setHostModalOpen(true);
            }}
            onDeleteHost={async (h) => {
              await deleteHost(h.id);
              await refreshBootstrap();
              notify(`已删除 ${h.name}`);
            }}
          />
        )}

        {sessions.length > 0 && (
          <div
            className="workspace-pane"
            style={{ display: activeTab === "hosts" ? "none" : "flex" }}
          >
            {activeSession && (
              <div className="session-toolbar">
                <div className="session-toolbar-left">
                  <span
                    className={`tab-dot${
                      exitedIds.has(activeSession.session_id)
                        ? " exited"
                        : activeSession.kind === "local"
                          ? " local"
                          : ""
                    }`}
                  />
                  <span style={{ fontWeight: 600 }}>{activeSession.label}</span>
                  <span className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                    {activeSession.kind === "local"
                      ? "localhost"
                      : `${activeSession.username}@${activeSession.hostname}:${activeSession.port}`}
                  </span>
                </div>

                <div className="session-toolbar-right">
                  <button
                    className="btn btn-ghost btn-sm"
                    title="查找终端输出 (⌘F)"
                    onClick={() => controllersRef.current.get(activeSession.session_id)?.openSearch()}
                  >
                    <Search size={13} />
                    查找
                  </button>
                  <button
                    className={`btn btn-ghost btn-sm${splitSecondId ? " active" : ""}`}
                    data-testid="toggle-split-btn"
                    onClick={() => void handleToggleSplit()}
                  >
                    <Columns2 size={13} />
                    分屏
                  </button>
                  {activeSession.kind === "ssh" && (
                    <>
                      <button
                        className={`btn btn-ghost btn-sm${rightTool === "sftp" ? " active" : ""}`}
                        data-testid="toggle-sftp-btn"
                        onClick={() => setRightTool((t) => (t === "sftp" ? "none" : "sftp"))}
                      >
                        <FolderOpen size={13} />
                        SFTP
                      </button>
                      <button
                        className={`btn btn-ghost btn-sm${rightTool === "tunnels" ? " active" : ""}`}
                        data-testid="toggle-tunnels-btn"
                        onClick={() => setRightTool((t) => (t === "tunnels" ? "none" : "tunnels"))}
                      >
                        <ArrowLeftRight size={13} />
                        端口转发{sessionTunnelCount > 0 ? ` · ${sessionTunnelCount}` : ""}
                      </button>
                    </>
                  )}
                  <button
                    className={`btn btn-ghost btn-sm${rightTool === "snippets" ? " active" : ""}`}
                    data-testid="toggle-snippets-btn"
                    onClick={() => setRightTool((t) => (t === "snippets" ? "none" : "snippets"))}
                  >
                    <Code2 size={13} />
                    命令片段
                  </button>
                  <button
                    className="btn btn-ghost btn-sm"
                    onClick={() => void handleCloseSession(activeSession.session_id)}
                  >
                    <Unplug size={13} />
                    断开
                  </button>
                </div>
              </div>
            )}

            <div className="session-body">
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
                  return (
                    <div
                      key={s.session_id}
                      style={{
                        display: isVis ? "flex" : "none",
                        width: "100%",
                        height: "100%",
                        minWidth: 0,
                        minHeight: 0,
                        order: isPrimary ? 1 : 2,
                      }}
                    >
                      <TerminalPane
                        sessionId={s.session_id}
                        settings={
                          boot?.settings ?? {
                            theme: "dark",
                            terminal_theme: "graphite",
                            terminal_font_size: 13,
                            terminal_font_family: "JetBrains Mono, SF Mono, Menlo, monospace",
                            cursor_style: "bar",
                            strict_host_key: true,
                            default_keepalive_secs: 20,
                          }
                        }
                        visible={isVis}
                        focusedSplit={Boolean(splitSecondId) && focusedPaneId === s.session_id}
                        onFocus={() => setFocusedPaneId(s.session_id)}
                        registerController={registerController}
                        pendingChunks={pendingChunks[s.session_id] ?? []}
                        onFlushedPending={flushPending}
                      />
                    </div>
                  );
                })}
              </div>

              {activeSession && rightTool === "sftp" && activeSession.kind === "ssh" && (
                <SftpBrowser
                  key={activeSession.session_id}
                  sessionId={activeSession.session_id}
                  progress={sftpProgress}
                  onNotify={notify}
                  onClose={() => setRightTool("none")}
                />
              )}

              {activeSession && rightTool === "tunnels" && activeSession.kind === "ssh" && (
                <TunnelsPanel
                  sessionId={activeSession.session_id}
                  hostId={activeSession.host_id}
                  savedTunnels={boot?.tunnels ?? []}
                  activeTunnels={activeTunnels}
                  onRefresh={refreshBootstrap}
                  onNotify={notify}
                  onClose={() => setRightTool("none")}
                />
              )}

              {activeSession && rightTool === "snippets" && (
                <SnippetsDrawer
                  snippets={boot?.snippets ?? []}
                  onRunSnippet={handleRunSnippet}
                  onRefresh={refreshBootstrap}
                  onNotify={notify}
                  onClose={() => setRightTool("none")}
                />
              )}
            </div>

            {activeSession && activeSession.kind === "ssh" && (
              <footer className="telemetry-bar mono" data-testid="telemetry-bar">
                <span>
                  {currentTelemetry?.available ? (
                    <>
                      {currentTelemetry.cpu_percent != null &&
                        `CPU ${currentTelemetry.cpu_percent.toFixed(1)}%`}
                      {currentTelemetry.mem_used_mb != null && currentTelemetry.mem_total_mb != null &&
                        ` · 内存 ${(currentTelemetry.mem_used_mb / 1024).toFixed(1)} / ${(currentTelemetry.mem_total_mb / 1024).toFixed(0)} GB`}
                      {currentTelemetry.disk_used_pct != null &&
                        ` · 磁盘 ${currentTelemetry.disk_used_pct}%`}
                      {currentTelemetry.load_1m && ` · 负载 ${currentTelemetry.load_1m}`}
                      {currentTelemetry.uptime_text && ` · 运行 ${currentTelemetry.uptime_text}`}
                    </>
                  ) : (
                    `${activeSession.hostname}:${activeSession.port}`
                  )}
                </span>
                <span>
                  {currentTelemetry ? `${currentTelemetry.rtt_ms} ms` : "已连接"}
                  {sessionTunnelCount > 0 ? ` · ${sessionTunnelCount} 隧道` : ""}
                </span>
              </footer>
            )}
          </div>
        )}
      </main>

      {hostModalOpen && (
        <HostModal
          initial={editingHost}
          defaultUser={boot?.default_user ?? "root"}
          localKeys={boot?.local_keys ?? []}
          onSave={async (host, pw, clearPw) => {
            await upsertHost(host, pw, clearPw);
            await refreshBootstrap();
            notify(`已保存 ${host.name}`);
          }}
          onClose={() => setHostModalOpen(false)}
        />
      )}

      {hostKeyFlow && (
        <HostKeyModal
          error={hostKeyFlow.error}
          onTrustAndSave={() => {
            const flow = hostKeyFlow;
            setHostKeyFlow(null);
            void executeConnect(
              { ...flow.req, host_key_policy: "trust_and_save" },
              flow.openTool,
            );
          }}
          onAcceptOnce={() => {
            const flow = hostKeyFlow;
            setHostKeyFlow(null);
            void executeConnect(
              { ...flow.req, host_key_policy: "accept_once" },
              flow.openTool,
            );
          }}
          onCancel={() => setHostKeyFlow(null)}
        />
      )}

      {authFlow && (
        <AuthPromptModal
          targetLabel={authFlow.req.name || `${authFlow.req.username}@${authFlow.req.hostname}`}
          message={authFlow.error.message}
          canSaveKeychain={Boolean(authFlow.req.host_id)}
          onSubmit={(pw, passphrase, saveKc) => {
            const flow = authFlow;
            setAuthFlow(null);
            void executeConnect(
              {
                ...flow.req,
                password: pw || flow.req.password,
                passphrase: passphrase || flow.req.passphrase,
              },
              flow.openTool,
              saveKc,
            );
          }}
          onCancel={() => setAuthFlow(null)}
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
        <SettingsModal
          settings={boot.settings}
          localKeys={boot.local_keys}
          sshAgentAvailable={boot.ssh_agent_available}
          onSave={handleSaveSettings}
          onClose={() => setSettingsOpen(false)}
        />
      )}

      {toast && (
        <div className={`toast${toast.isError ? " error" : ""}`} data-testid="toast">
          {toast.msg}
        </div>
      )}
    </div>
  );
}
export default App;
