import { Channel, invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { demoBackend } from "./demoData";
import type {
  ActiveTunnelInfo,
  BastionSettings,
  CommandSnippet,
  ConnectPhaseEvent,
  ConnectRequest,
  DesktopConnectRequest,
  DesktopInputEvent,
  DiscoveredPeer,
  GithubDeviceStartResult,
  HostProfile,
  IncomingApprovalEvent,
  LocalSshKeyInfo,
  LocalStreamPermissions,
  MonoFontOption,
  PeerConnectRequest,
  PeerGithubPollResponse,
  PeerHostConfigUpdate,
  PeerRuntimeStatus,
  ServerTelemetry,
  SessionSummary,
  SftpDirListing,
  SftpEntry,
  SftpTransferProgress,
  SshConfigHostInput,
  SshConfigRawDoc,
  TerminalExitEvent,
  TerminalOutputChunk,
  TunnelSpec,
  UpdateCheckResult,
  UpdateProgressEvent,
  WorkspaceBootstrap,
} from "./types";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

export function isTauriRuntime(): boolean {
  const forceDemo =
    typeof window !== "undefined" &&
    new URLSearchParams(window.location.search).get("demo") === "1";
  if (forceDemo) return false;
  return typeof window !== "undefined" && typeof window.__TAURI_INTERNALS__ !== "undefined";
}

export function encodeUtf8Base64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function decodeBase64Bytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

const demoTermListeners = new Set<(chunk: TerminalOutputChunk) => void>();
const demoExitListeners = new Set<(evt: TerminalExitEvent) => void>();
const demoUpdateListeners = new Set<(evt: UpdateProgressEvent) => void>();
const demoPhaseListeners = new Set<(evt: ConnectPhaseEvent) => void>();
const demoActiveCancels = new Map<string, () => void>();

function emitDemoPhase(connectId: string | undefined, phase: string, detail?: string | null) {
  if (!connectId) return;
  const evt: ConnectPhaseEvent = { connect_id: connectId, phase, detail: detail ?? null };
  for (const cb of demoPhaseListeners) cb(evt);
}

demoBackend.onTermData = (sessionId, text) => {
  const chunk: TerminalOutputChunk = {
    session_id: sessionId,
    data_b64: encodeUtf8Base64(text),
  };
  for (const cb of demoTermListeners) cb(chunk);
};

demoBackend.onTermExit = (sessionId, reason) => {
  const evt: TerminalExitEvent = { session_id: sessionId, reason };
  for (const cb of demoExitListeners) cb(evt);
};

export async function getBootstrap(): Promise<WorkspaceBootstrap> {
  if (!isTauriRuntime()) return demoBackend.bootstrap();
  return invoke<WorkspaceBootstrap>("get_bootstrap");
}

export async function upsertHost(
  host: HostProfile,
  password?: string | null,
  clearPassword?: boolean,
): Promise<HostProfile> {
  if (!isTauriRuntime()) {
    const idx = demoBackend.vaultHosts.findIndex((h) => h.id === host.id);
    const saved: HostProfile = {
      ...host,
      id: host.id || `host-${Date.now()}`,
      source: "vault",
      has_saved_password: clearPassword
        ? false
        : password
          ? true
          : host.has_saved_password,
    };
    if (idx >= 0) demoBackend.vaultHosts[idx] = saved;
    else demoBackend.vaultHosts.unshift(saved);
    return saved;
  }
  return invoke<HostProfile>("upsert_host", {
    host,
    password: password ?? null,
    clearPassword: clearPassword ?? false,
  });
}

export async function deleteHost(hostId: string): Promise<void> {
  if (!isTauriRuntime()) {
    demoBackend.vaultHosts = demoBackend.vaultHosts.filter((h) => h.id !== hostId);
    return;
  }
  return invoke("delete_host", { hostId });
}

export async function upsertSshConfigHost(
  input: SshConfigHostInput,
  password?: string | null,
  clearPassword?: boolean,
): Promise<void> {
  if (!isTauriRuntime()) {
    demoBackend.upsertSshConfigHost(input, password, clearPassword);
    return;
  }
  return invoke("upsert_ssh_config_host", {
    input,
    password: password ?? null,
    clearPassword: clearPassword ?? false,
  });
}

export async function deleteSshConfigHost(
  alias: string,
  configFile?: string | null,
): Promise<boolean> {
  if (!isTauriRuntime()) {
    return demoBackend.deleteSshConfigHost(alias);
  }
  return invoke<boolean>("delete_ssh_config_host", {
    alias,
    configFile: configFile ?? null,
  });
}

export async function readSshConfigRaw(configFile?: string | null): Promise<SshConfigRawDoc> {
  if (!isTauriRuntime()) {
    return demoBackend.readSshConfigRaw();
  }
  return invoke<SshConfigRawDoc>("read_ssh_config_raw", { configFile: configFile ?? null });
}

export async function writeSshConfigRaw(
  content: string,
  configFile?: string | null,
): Promise<void> {
  if (!isTauriRuntime()) {
    demoBackend.writeSshConfigRaw(content);
    return;
  }
  return invoke("write_ssh_config_raw", { configFile: configFile ?? null, content });
}

export async function upsertTunnel(spec: TunnelSpec): Promise<TunnelSpec> {
  if (!isTauriRuntime()) {
    const saved = { ...spec, id: spec.id || `tun-${Date.now()}` };
    const idx = demoBackend.tunnels.findIndex((t) => t.id === saved.id);
    if (idx >= 0) demoBackend.tunnels[idx] = saved;
    else demoBackend.tunnels.push(saved);
    return saved;
  }
  return invoke<TunnelSpec>("upsert_tunnel", { spec });
}

export async function deleteTunnel(tunnelId: string): Promise<void> {
  if (!isTauriRuntime()) {
    demoBackend.tunnels = demoBackend.tunnels.filter((t) => t.id !== tunnelId);
    return;
  }
  return invoke("delete_tunnel", { tunnelId });
}

export async function upsertSnippet(snippet: CommandSnippet): Promise<CommandSnippet> {
  if (!isTauriRuntime()) {
    const saved = { ...snippet, id: snippet.id || `snip-${Date.now()}` };
    const idx = demoBackend.snippets.findIndex((s) => s.id === saved.id);
    if (idx >= 0) demoBackend.snippets[idx] = saved;
    else demoBackend.snippets.push(saved);
    return saved;
  }
  return invoke<CommandSnippet>("upsert_snippet", { snippet });
}

export async function deleteSnippet(snippetId: string): Promise<void> {
  if (!isTauriRuntime()) {
    demoBackend.snippets = demoBackend.snippets.filter((s) => s.id !== snippetId);
    return;
  }
  return invoke("delete_snippet", { snippetId });
}

export async function saveSettings(settings: BastionSettings): Promise<BastionSettings> {
  if (!isTauriRuntime()) {
    demoBackend.settings = { ...settings };
    return demoBackend.settings;
  }
  return invoke<BastionSettings>("save_settings", { settings });
}

export async function connectSsh(
  req: ConnectRequest,
  savePasswordToKeychain = false,
  connectId?: string,
): Promise<SessionSummary> {
  if (!isTauriRuntime()) {
    if (req.hostname === "slow.demo") {
      const stages: Array<[string, number]> = [
        ["resolving", 180],
        ["tcp_connecting", 240],
        ["handshake", 260],
        ["authenticating", 240],
        ["opening_shell", 160],
      ];
      let aborted = false;
      await new Promise<void>((resolve, reject) => {
        let timer: number | null = null;
        let idx = 0;
        const cancel = () => {
          aborted = true;
          if (timer !== null) window.clearTimeout(timer);
          if (connectId) demoActiveCancels.delete(connectId);
          reject(JSON.stringify({ code: "CANCELLED", message: "已取消连接" }));
        };
        if (connectId) demoActiveCancels.set(connectId, cancel);
        const step = () => {
          if (aborted) return;
          if (idx >= stages.length) {
            if (connectId) demoActiveCancels.delete(connectId);
            resolve();
            return;
          }
          const [phase, delay] = stages[idx++];
          emitDemoPhase(connectId, phase, `${req.hostname}:${req.port}`);
          timer = window.setTimeout(step, delay);
        };
        step();
      });
    }
    return demoBackend.connectSsh(req);
  }
  return invoke<SessionSummary>("connect_ssh", {
    req,
    savePasswordToKeychain,
    connectId: connectId ?? null,
  });
}

export async function cancelConnect(connectId: string): Promise<boolean> {
  if (!isTauriRuntime()) {
    const cancel = demoActiveCancels.get(connectId);
    if (cancel) {
      cancel();
      return true;
    }
    return false;
  }
  return invoke<boolean>("cancel_connect", { connectId });
}

export async function subscribeConnectPhases(
  onPhase: (evt: ConnectPhaseEvent) => void,
): Promise<() => void> {
  if (!isTauriRuntime()) {
    demoPhaseListeners.add(onPhase);
    return () => {
      demoPhaseListeners.delete(onPhase);
    };
  }
  const un = await listen<ConnectPhaseEvent>("bastion://connect-phase", (e) =>
    onPhase(e.payload),
  );
  return () => {
    un();
  };
}

export async function connectDesktop(
  req: DesktopConnectRequest,
  onFrame: (bytes: Uint8Array) => void,
  savePasswordToKeychain = false,
  connectId?: string,
): Promise<SessionSummary> {
  if (!isTauriRuntime()) {
    const stages: Array<[string, number]> = [
      [req.proxy_jump ? "proxy_jump" : "tcp_connecting", 70],
      ["handshake", 70],
      ["authenticating", 70],
      ["opening_shell", 40],
    ];
    let aborted = false;
    await new Promise<void>((resolve, reject) => {
      let timer: number | null = null;
      let idx = 0;
      const cancel = () => {
        aborted = true;
        if (timer !== null) window.clearTimeout(timer);
        if (connectId) demoActiveCancels.delete(connectId);
        reject(JSON.stringify({ code: "CANCELLED", message: "已取消连接" }));
      };
      if (connectId) demoActiveCancels.set(connectId, cancel);
      const step = () => {
        if (aborted) return;
        if (idx >= stages.length) {
          if (connectId) demoActiveCancels.delete(connectId);
          resolve();
          return;
        }
        const [phase, delay] = stages[idx++];
        emitDemoPhase(connectId, phase, `${req.hostname}:${req.port}`);
        timer = window.setTimeout(step, delay);
      };
      step();
    });
    return demoBackend.connectDesktop(req, onFrame);
  }
  const channel = new Channel<ArrayBuffer | Uint8Array | number[]>();
  channel.onmessage = (payload) => {
    if (payload instanceof Uint8Array) {
      onFrame(payload);
    } else if (payload instanceof ArrayBuffer) {
      onFrame(new Uint8Array(payload));
    } else if (Array.isArray(payload)) {
      onFrame(new Uint8Array(payload));
    }
  };
  return invoke<SessionSummary>("connect_desktop", {
    req,
    savePasswordToKeychain,
    connectId: connectId ?? null,
    onFrame: channel,
  });
}

export async function desktopSendInput(
  sessionId: string,
  event: DesktopInputEvent,
): Promise<void> {
  if (!isTauriRuntime()) {
    demoBackend.sendDesktopInput(sessionId, event);
    return;
  }
  return invoke("desktop_send_input", { sessionId, event });
}

export async function openLocalShell(
  cols: number,
  rows: number,
  cwd?: string,
): Promise<SessionSummary> {
  if (!isTauriRuntime()) {
    return demoBackend.openLocalShell();
  }
  return invoke<SessionSummary>("open_local_shell", { cols, rows, cwd: cwd ?? null });
}

export async function disconnectSession(sessionId: string): Promise<void> {
  if (!isTauriRuntime()) {
    demoBackend.disconnect(sessionId);
    return;
  }
  return invoke("disconnect_session", { sessionId });
}

export async function terminalWrite(sessionId: string, text: string): Promise<void> {
  if (!isTauriRuntime()) {
    demoBackend.writeTerminal(sessionId, text);
    return;
  }
  return invoke("terminal_write", {
    sessionId,
    data: text,
  });
}

export async function terminalResize(
  sessionId: string,
  cols: number,
  rows: number,
): Promise<void> {
  if (!isTauriRuntime()) return;
  return invoke("terminal_resize", { sessionId, cols, rows });
}

export async function pollServerTelemetry(sessionId: string): Promise<ServerTelemetry> {
  if (!isTauriRuntime()) return demoBackend.pollTelemetry(sessionId);
  return invoke<ServerTelemetry>("poll_server_telemetry", { sessionId });
}

export async function sftpListDir(
  sessionId: string,
  path: string,
  limit?: number,
): Promise<SftpDirListing> {
  if (!isTauriRuntime()) return demoBackend.sftpListDir(path, limit);
  return invoke<SftpDirListing>("sftp_list_dir", {
    sessionId,
    path,
    limit: limit ?? null,
  });
}

export async function sftpSearchDir(
  sessionId: string,
  path: string,
  query: string,
  limit?: number,
): Promise<SftpDirListing> {
  if (!isTauriRuntime()) return demoBackend.sftpSearchDir(path, query, limit);
  return invoke<SftpDirListing>("sftp_search_dir", {
    sessionId,
    path,
    query,
    limit: limit ?? null,
  });
}

export async function sftpStatEntry(
  sessionId: string,
  remotePath: string,
): Promise<SftpEntry> {
  if (!isTauriRuntime()) return demoBackend.sftpStatEntry(remotePath);
  return invoke<SftpEntry>("sftp_stat_entry", { sessionId, remotePath });
}

export async function sftpReadText(sessionId: string, remotePath: string): Promise<string> {
  if (!isTauriRuntime()) return demoBackend.sftpReadText(remotePath);
  return invoke<string>("sftp_read_text", { sessionId, remotePath });
}

export async function sftpWriteText(
  sessionId: string,
  remotePath: string,
  content: string,
): Promise<void> {
  if (!isTauriRuntime()) {
    demoBackend.sftpWriteText(remotePath, content);
    return;
  }
  return invoke("sftp_write_text", { sessionId, remotePath, content });
}

export async function sftpUpload(
  sessionId: string,
  localPath: string,
  remotePath: string,
): Promise<number> {
  if (!isTauriRuntime()) return 0;
  return invoke<number>("sftp_upload", { sessionId, localPath, remotePath });
}

export async function sftpDownload(
  sessionId: string,
  remotePath: string,
  localPath: string,
): Promise<number> {
  if (!isTauriRuntime()) return 0;
  return invoke<number>("sftp_download", { sessionId, remotePath, localPath });
}

export async function sftpMkdir(sessionId: string, remotePath: string): Promise<void> {
  if (!isTauriRuntime()) {
    demoBackend.sftpMkdir(remotePath);
    return;
  }
  return invoke("sftp_mkdir", { sessionId, remotePath });
}

export async function sftpRename(
  sessionId: string,
  oldPath: string,
  newPath: string,
): Promise<void> {
  if (!isTauriRuntime()) {
    demoBackend.sftpRename(oldPath, newPath);
    return;
  }
  return invoke("sftp_rename", { sessionId, oldPath, newPath });
}

export async function sftpDelete(
  sessionId: string,
  remotePath: string,
  isDir: boolean,
): Promise<void> {
  if (!isTauriRuntime()) {
    demoBackend.sftpDelete(remotePath);
    return;
  }
  return invoke("sftp_delete", { sessionId, remotePath, isDir });
}

export async function sftpChmod(
  sessionId: string,
  remotePath: string,
  mode: number,
): Promise<void> {
  if (!isTauriRuntime()) {
    demoBackend.sftpChmod(remotePath, mode);
    return;
  }
  return invoke("sftp_chmod", { sessionId, remotePath, mode });
}

export async function startTunnel(
  sessionId: string,
  spec: TunnelSpec,
): Promise<ActiveTunnelInfo> {
  if (!isTauriRuntime()) return demoBackend.startTunnel(sessionId, spec);
  return invoke<ActiveTunnelInfo>("start_tunnel", { sessionId, spec });
}

export async function stopTunnel(tunnelId: string): Promise<void> {
  if (!isTauriRuntime()) {
    demoBackend.stopTunnel(tunnelId);
    return;
  }
  return invoke("stop_tunnel", { tunnelId });
}

export async function listActiveTunnels(): Promise<ActiveTunnelInfo[]> {
  if (!isTauriRuntime()) return Array.from(demoBackend.activeTunnels.values());
  return invoke<ActiveTunnelInfo[]>("list_active_tunnels");
}

export async function pickPrivateKeyFile(): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  return invoke<string | null>("pick_private_key_file");
}

export async function importSshKeyFile(
  sourcePath: string,
  name?: string | null,
): Promise<LocalSshKeyInfo> {
  if (!isTauriRuntime()) return demoBackend.importSshKey(name || sourcePath.split("/").pop() || "imported.pem", "-----BEGIN OPENSSH PRIVATE KEY-----\ndemo\n-----END OPENSSH PRIVATE KEY-----\n");
  return invoke<LocalSshKeyInfo>("import_ssh_key_file", {
    sourcePath,
    name: name ?? null,
  });
}

export async function importSshKeyContent(
  name: string,
  content: string,
): Promise<LocalSshKeyInfo> {
  if (!isTauriRuntime()) return demoBackend.importSshKey(name, content);
  return invoke<LocalSshKeyInfo>("import_ssh_key_content", { name, content });
}

export async function deleteManagedSshKey(path: string): Promise<boolean> {
  if (!isTauriRuntime()) return demoBackend.deleteManagedSshKey(path);
  return invoke<boolean>("delete_managed_ssh_key", { path });
}

export async function pickLocalFile(): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  return invoke<string | null>("pick_local_file");
}

export async function pickLocalFiles(): Promise<string[]> {
  if (!isTauriRuntime()) return [];
  return invoke<string[]>("pick_local_files");
}

export async function listMonoFonts(): Promise<MonoFontOption[]> {
  if (!isTauriRuntime()) {
    return [
      {
        label: "JetBrainsMono Nerd Font Mono",
        value:
          '"JetBrainsMono Nerd Font Mono", "JetBrainsMono Nerd Font", ui-monospace, "SF Mono", Menlo, monospace',
      },
      {
        label: "JetBrainsMono Nerd Font",
        value: '"JetBrainsMono Nerd Font", ui-monospace, "SF Mono", Menlo, monospace',
      },
      {
        label: "SF Mono",
        value: 'ui-monospace, "SF Mono", Menlo, monospace',
      },
      {
        label: "Menlo",
        value: "Menlo, Monaco, monospace",
      },
    ];
  }
  return invoke<MonoFontOption[]>("list_mono_fonts");
}

export async function pickLocalSavePath(defaultName: string): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  return invoke<string | null>("pick_local_save_path", { defaultName });
}

export async function openLocalUrl(port: number): Promise<void> {
  if (!isTauriRuntime()) {
    window.open(`http://127.0.0.1:${port}`, "_blank", "noopener,noreferrer");
    return;
  }
  return invoke("open_local_url", { port });
}

export async function openExternalUrl(url: string): Promise<void> {
  const clean = url.trim();
  if (!clean.startsWith("https://") && !clean.startsWith("http://")) return;
  if (!isTauriRuntime()) {
    window.open(clean, "_blank", "noopener,noreferrer");
    return;
  }
  return invoke("open_external_url", { url: clean });
}

export async function subscribeMenuEvents(handlers: {
  onOpenSettings: () => void;
  onOpenPalette: () => void;
  onCloseActiveTab: () => void;
  onCheckUpdates: () => void;
  onZoom: (delta: number) => void;
}): Promise<() => void> {
  if (!isTauriRuntime()) return () => {};
  const un1 = await listen("bastion://open-settings", () => handlers.onOpenSettings());
  const un2 = await listen("bastion://open-palette", () => handlers.onOpenPalette());
  const un3 = await listen("bastion://close-active-tab", () => handlers.onCloseActiveTab());
  const un4 = await listen("bastion://check-updates", () => handlers.onCheckUpdates());
  const un5 = await listen<number>("bastion://zoom", (e) => handlers.onZoom(e.payload));
  return () => {
    un1();
    un2();
    un3();
    un4();
    un5();
  };
}

export async function getAppVersion(): Promise<string> {
  if (!isTauriRuntime()) return "0.1.0";
  return invoke<string>("get_app_version");
}

export async function checkForUpdates(): Promise<UpdateCheckResult> {
  if (!isTauriRuntime()) {
    return demoBackend.checkForUpdates();
  }
  return invoke<UpdateCheckResult>("check_for_updates");
}

export async function installPendingUpdate(): Promise<void> {
  if (!isTauriRuntime()) {
    await demoBackend.installPendingUpdate((evt) => {
      for (const cb of demoUpdateListeners) cb(evt);
    });
    return;
  }
  return invoke("install_pending_update");
}

export async function subscribeUpdateProgress(
  onProgress: (evt: UpdateProgressEvent) => void,
): Promise<() => void> {
  if (!isTauriRuntime()) {
    demoUpdateListeners.add(onProgress);
    return () => {
      demoUpdateListeners.delete(onProgress);
    };
  }
  const un = await listen<UpdateProgressEvent>("bastion://update-progress", (e) =>
    onProgress(e.payload),
  );
  return () => {
    un();
  };
}

export async function subscribeTerminalEvents(
  onData: (chunk: TerminalOutputChunk) => void,
  onExit: (evt: TerminalExitEvent) => void,
  onProgress: (p: SftpTransferProgress) => void,
  onOpenLocal: () => void,
): Promise<() => void> {
  if (!isTauriRuntime()) {
    demoTermListeners.add(onData);
    demoExitListeners.add(onExit);
    return () => {
      demoTermListeners.delete(onData);
      demoExitListeners.delete(onExit);
    };
  }
  const un1 = await listen<TerminalOutputChunk>("bastion://term-data", (e) => onData(e.payload));
  const un2 = await listen<TerminalExitEvent>("bastion://term-exit", (e) => onExit(e.payload));
  const un3 = await listen<SftpTransferProgress>("bastion://sftp-progress", (e) =>
    onProgress(e.payload),
  );
  const un4 = await listen("bastion://open-local-shell", () => onOpenLocal());
  return () => {
    un1();
    un2();
    un3();
    un4();
  };
}

let demoPeerStatus: PeerRuntimeStatus = {
  device_id: "482910374",
  formatted_device_id: "482 910 374",
  device_name: "MacBook Pro",
  pubkey_b64: "demo-self-pubkey",
  fingerprint: "a1b2c3d4e5f60718",
  host_enabled: false,
  allow_approval: true,
  has_access_password: false,
  relay_addr: null,
  account_username: null,
  has_relay_token: false,
  relay_connected: false,
  relay_error: null,
  lan_listen_port: null,
  lan_addrs: ["192.168.31.48"],
  active_incoming: [],
  trusted_peers: [],
  permissions: {
    screen_recording: true,
    accessibility: true,
    agent_ready: true,
    supported: true,
    stable_signer: false,
    signer_name: null,
  },
};

const demoDiscoveredPeers: DiscoveredPeer[] = [
  {
    device_id: "739204815",
    device_name: "Mac mini",
    pubkey_b64: "demo-macmini-pubkey",
    fingerprint: "98f7e6d5c4b3a210",
    os: "macOS",
    arch: "aarch64",
    lan_addrs: ["192.168.31.117:21118"],
    via_lan: true,
    via_relay: true,
    has_password: true,
    allow_approval: true,
    is_trusted: false,
    last_seen_ms: Date.now(),
  },
];

export async function getPeerStatus(checkPermissions = false): Promise<PeerRuntimeStatus> {
  if (!isTauriRuntime()) {
    return structuredClone(demoPeerStatus);
  }
  return invoke<PeerRuntimeStatus>("get_peer_status", { checkPermissions });
}

export async function updatePeerConfig(patch: PeerHostConfigUpdate): Promise<PeerRuntimeStatus> {
  if (!isTauriRuntime()) {
    if (patch.device_name != null && patch.device_name.trim()) {
      demoPeerStatus.device_name = patch.device_name.trim();
    }
    if (patch.host_enabled != null) {
      demoPeerStatus.host_enabled = patch.host_enabled;
      demoPeerStatus.lan_listen_port = patch.host_enabled ? 21118 : null;
    }
    if (patch.allow_approval != null) {
      demoPeerStatus.allow_approval = patch.allow_approval;
    }
    if (patch.access_password != null) {
      demoPeerStatus.has_access_password = patch.access_password.trim().length > 0;
    }
    if (patch.relay_addr != null) {
      const cleaned = patch.relay_addr.trim();
      demoPeerStatus.relay_addr = cleaned ? (cleaned.includes(":") ? cleaned : `${cleaned}:24433`) : null;
      demoPeerStatus.relay_connected = Boolean(demoPeerStatus.host_enabled && demoPeerStatus.relay_addr);
    }
    if (patch.relay_token != null) {
      demoPeerStatus.has_relay_token = patch.relay_token.trim().length > 0;
    }
    return structuredClone(demoPeerStatus);
  }
  return invoke<PeerRuntimeStatus>("update_peer_config", { patch });
}

export async function discoverPeers(): Promise<DiscoveredPeer[]> {
  if (!isTauriRuntime()) {
    return structuredClone(demoDiscoveredPeers);
  }
  return invoke<DiscoveredPeer[]>("discover_peers");
}

export async function connectPeerDesktop(
  req: PeerConnectRequest,
  onFrame: (bytes: Uint8Array) => void,
  connectId?: string,
): Promise<SessionSummary> {
  if (!isTauriRuntime()) {
    return demoBackend.connectDesktop(
      {
        name: req.target_name || req.target_device_id,
        protocol: "vnc",
        hostname: req.lan_addrs[0] || req.target_device_id,
        port: 21118,
        username: "",
        width: req.width,
        height: req.height,
        host_key_policy: "strict",
      },
      onFrame,
    );
  }
  const channel = new Channel<ArrayBuffer | Uint8Array | number[]>();
  channel.onmessage = (payload) => {
    if (payload instanceof Uint8Array) {
      onFrame(payload);
    } else if (payload instanceof ArrayBuffer) {
      onFrame(new Uint8Array(payload));
    } else if (Array.isArray(payload)) {
      onFrame(new Uint8Array(payload));
    }
  };
  return invoke<SessionSummary>("connect_peer_desktop", {
    req,
    connectId: connectId ?? null,
    onFrame: channel,
  });
}

export async function respondPeerApproval(
  requestId: string,
  allow: boolean,
  remember: boolean,
): Promise<boolean> {
  if (!isTauriRuntime()) return true;
  return invoke<boolean>("respond_peer_approval", { requestId, allow, remember });
}

export async function revokeTrustedPeer(pubkeyB64: string): Promise<PeerRuntimeStatus> {
  if (!isTauriRuntime()) {
    demoPeerStatus.trusted_peers = demoPeerStatus.trusted_peers.filter(
      (p) => p.pubkey_b64 !== pubkeyB64,
    );
    return structuredClone(demoPeerStatus);
  }
  return invoke<PeerRuntimeStatus>("revoke_trusted_peer", { pubkeyB64 });
}

export async function disconnectIncomingPeers(): Promise<number> {
  if (!isTauriRuntime()) {
    const n = demoPeerStatus.active_incoming.length;
    demoPeerStatus.active_incoming = [];
    return n;
  }
  return invoke<number>("disconnect_incoming_peers");
}

export async function requestLocalStreamPermissions(): Promise<LocalStreamPermissions> {
  if (!isTauriRuntime()) {
    return {
      screen_recording: true,
      accessibility: true,
      agent_ready: true,
      supported: true,
      stable_signer: demoPeerStatus.permissions.stable_signer ?? false,
      signer_name: demoPeerStatus.permissions.signer_name ?? null,
    };
  }
  return invoke<LocalStreamPermissions>("request_local_stream_permissions");
}

export async function setupLocalStreamSigner(): Promise<LocalStreamPermissions> {
  if (!isTauriRuntime()) {
    demoPeerStatus.permissions = {
      ...demoPeerStatus.permissions,
      stable_signer: true,
      signer_name: "BastionStream Local Signer",
    };
    return structuredClone(demoPeerStatus.permissions);
  }
  return invoke<LocalStreamPermissions>("setup_local_stream_signer");
}

export async function peerAccountRegister(
  relayAddr: string,
  username: string,
  password: string,
  inviteCode: string,
): Promise<PeerRuntimeStatus> {
  if (!isTauriRuntime()) {
    const cleanedAddr = relayAddr.trim();
    const normUser = username.trim().toLowerCase();
    if (!cleanedAddr) throw new Error("请输入有效的中继服务器地址");
    if (normUser.length < 3) throw new Error("账号长度需在 3 到 48 个字符之间");
    if (password.length < 6) throw new Error("账号密码至少 6 位");
    demoPeerStatus.relay_addr = cleanedAddr.includes(":") ? cleanedAddr : `${cleanedAddr}:24433`;
    demoPeerStatus.account_username = normUser;
    demoPeerStatus.host_enabled = true;
    demoPeerStatus.relay_connected = true;
    demoPeerStatus.lan_listen_port = 21118;
    for (const p of demoDiscoveredPeers) {
      p.same_account = true;
      p.is_trusted = true;
    }
    return structuredClone(demoPeerStatus);
  }
  return invoke<PeerRuntimeStatus>("peer_account_register", {
    relayAddr,
    username,
    password,
    inviteCode,
  });
}

export async function peerAccountLogin(
  relayAddr: string,
  username: string,
  password: string,
): Promise<PeerRuntimeStatus> {
  if (!isTauriRuntime()) {
    return peerAccountRegister(relayAddr, username, password, "");
  }
  return invoke<PeerRuntimeStatus>("peer_account_login", {
    relayAddr,
    username,
    password,
  });
}

export async function peerAccountLogout(): Promise<PeerRuntimeStatus> {
  if (!isTauriRuntime()) {
    demoPeerStatus.account_username = null;
    for (const p of demoDiscoveredPeers) {
      p.same_account = false;
      p.is_trusted = false;
    }
    return structuredClone(demoPeerStatus);
  }
  return invoke<PeerRuntimeStatus>("peer_account_logout");
}

let demoGithubPollCount = 0;

export async function peerGithubDeviceStart(
  relayAddr: string,
  inviteCode = "",
): Promise<GithubDeviceStartResult> {
  if (!isTauriRuntime()) {
    const cleanedAddr = relayAddr.trim();
    if (!cleanedAddr) throw new Error("请输入有效的中继服务器地址");
    demoGithubPollCount = 0;
    return {
      flow_id: `demo-gh-${Date.now()}`,
      user_code: "BSTN-2026",
      verification_uri: "https://github.com/login/device",
      expires_in: 900,
      interval: 1,
    };
  }
  return invoke<GithubDeviceStartResult>("peer_github_device_start", {
    relayAddr,
    inviteCode,
  });
}

export async function peerGithubDevicePoll(
  relayAddr: string,
  flowId: string,
): Promise<PeerGithubPollResponse> {
  if (!isTauriRuntime()) {
    demoGithubPollCount += 1;
    if (demoGithubPollCount < 2) {
      return { state: "pending", interval: 1 };
    }
    const cleanedAddr = relayAddr.trim();
    demoPeerStatus.relay_addr = cleanedAddr.includes(":") ? cleanedAddr : `${cleanedAddr}:24433`;
    demoPeerStatus.account_username = "@jwjw000";
    demoPeerStatus.host_enabled = true;
    demoPeerStatus.relay_connected = true;
    demoPeerStatus.lan_listen_port = 21118;
    for (const p of demoDiscoveredPeers) {
      p.same_account = true;
      p.is_trusted = true;
    }
    return { state: "completed", status: structuredClone(demoPeerStatus) };
  }
  return invoke<PeerGithubPollResponse>("peer_github_device_poll", {
    relayAddr,
    flowId,
  });
}

export async function openMacosPrivacyPane(
  pane: "screen_recording" | "accessibility",
): Promise<void> {
  if (!isTauriRuntime()) return;
  return invoke("open_macos_privacy_pane", { pane });
}

export async function subscribePeerEvents(handlers: {
  onIncomingApproval: (req: IncomingApprovalEvent) => void;
  onStatusChanged: () => void;
}): Promise<() => void> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  const un1 = await listen<IncomingApprovalEvent>("bastion://peer-incoming-approval", (e) =>
    handlers.onIncomingApproval(e.payload),
  );
  const un2 = await listen("bastion://peer-status-changed", () => handlers.onStatusChanged());
  return () => {
    un1();
    un2();
  };
}
