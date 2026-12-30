export type HostProtocol = "ssh" | "rdp" | "vnc" | "stream" | string;

export interface HostProfile {
  id: string;
  name: string;
  protocol?: HostProtocol;
  hostname: string;
  port: number;
  username: string;
  domain?: string | null;
  auth_kind: "auto" | "agent" | "key" | "password" | string;
  identity_file?: string | null;
  proxy_jump?: string | null;
  desktop_width?: number | null;
  desktop_height?: number | null;
  group: string;
  tags: string[];
  color: string;
  startup_command?: string | null;
  keepalive_secs: number;
  forward_agent?: boolean;
  source: "vault" | "ssh_config" | string;
  config_file?: string | null;
  last_connected_at?: string | null;
  has_saved_password: boolean;
}

export interface SshConfigHostInput {
  original_alias?: string | null;
  config_file?: string | null;
  alias: string;
  hostname: string;
  port: number;
  username: string;
  identity_file?: string | null;
  proxy_jump?: string | null;
  keepalive_secs?: number | null;
  forward_agent?: boolean | null;
}

export interface SshConfigRawDoc {
  path: string;
  content: string;
}

export interface TunnelSpec {
  id: string;
  name: string;
  host_id: string;
  kind: "local" | "remote" | "dynamic" | string;
  bind_host: string;
  bind_port: number;
  target_host: string;
  target_port: number;
  auto_start: boolean;
}

export interface ActiveTunnelInfo {
  tunnel_id: string;
  session_id: string;
  name: string;
  kind: "local" | "remote" | "dynamic" | string;
  bind_host: string;
  bind_port: number;
  target_host: string;
  target_port: number;
  active_connections: number;
  bytes_up: number;
  bytes_down: number;
  started_at: string;
}

export interface CommandSnippet {
  id: string;
  name: string;
  group: string;
  command: string;
  auto_enter: boolean;
}

export interface LocalSshKeyInfo {
  name: string;
  path: string;
  pub_path?: string | null;
  key_type: string;
  fingerprint?: string | null;
  encrypted?: boolean;
  has_passphrase_hint?: boolean;
  permissions_ok: boolean;
  managed?: boolean;
}

export interface BastionSettings {
  theme: "dark" | "light" | string;
  terminal_theme: "graphite" | "porcelain" | "tokyo-night" | "nord" | string;
  terminal_font_size: number;
  terminal_font_family: string;
  terminal_line_height?: number;
  cursor_style: "bar" | "block" | "underline" | string;
  cursor_blink?: boolean;
  strict_host_key: boolean;
  default_keepalive_secs: number;
  auto_check_updates?: boolean;
}

export interface MonoFontOption {
  label: string;
  value: string;
}

export interface UpdateCheckResult {
  current_version: string;
  available: boolean;
  version?: string | null;
  date?: string | null;
  notes?: string | null;
}

export interface UpdateProgressEvent {
  phase: "downloading" | "verifying" | "installing" | "ready" | "error" | string;
  downloaded_bytes: number;
  total_bytes?: number | null;
  message?: string | null;
}

export interface WorkspaceBootstrap {
  vault_hosts: HostProfile[];
  ssh_config_hosts: HostProfile[];
  tunnels: TunnelSpec[];
  snippets: CommandSnippet[];
  local_keys: LocalSshKeyInfo[];
  settings: BastionSettings;
  ssh_agent_available: boolean;
  default_user: string;
}

export type HostKeyPolicy = "strict" | "trust_and_save" | "accept_once";

export interface ConnectRequest {
  host_id?: string | null;
  name?: string | null;
  hostname: string;
  port: number;
  username: string;
  auth_kind: string;
  password?: string | null;
  identity_file?: string | null;
  passphrase?: string | null;
  proxy_jump?: string | null;
  keepalive_secs: number;
  forward_agent?: boolean;
  cols: number;
  rows: number;
  startup_command?: string | null;
  host_key_policy: HostKeyPolicy;
}

export interface DesktopConnectRequest {
  host_id?: string | null;
  name?: string | null;
  protocol: "rdp" | "vnc" | "stream" | string;
  hostname: string;
  port: number;
  username: string;
  domain?: string | null;
  password?: string | null;
  proxy_jump?: string | null;
  tunnel_session_id?: string | null;
  width: number;
  height: number;
  codec?: "hevc" | "h264" | string | null;
  host_key_policy: HostKeyPolicy;
}

export type DesktopInputEvent =
  | { type: "mouse_move"; x: number; y: number }
  | { type: "mouse_button"; x: number; y: number; button: number; pressed: boolean }
  | { type: "mouse_wheel"; x: number; y: number; delta_x: number; delta_y: number }
  | { type: "key"; code: string; key: string; pressed: boolean }
  | { type: "unicode_text"; text: string }
  | { type: "clipboard_text"; text: string }
  | { type: "resize"; width: number; height: number }
  | { type: "send_ctrl_alt_del" }
  | { type: "refresh" }
  | { type: "close" };

export const DESKTOP_FRAME_RESIZE = 0x01;
export const DESKTOP_FRAME_RGBA_RECT = 0x02;
export const DESKTOP_FRAME_COPY_RECT = 0x03;
export const DESKTOP_FRAME_CLIPBOARD = 0x04;
export const DESKTOP_FRAME_STATUS = 0x05;
export const DESKTOP_FRAME_JPEG_RECT = 0x06;
export const DESKTOP_FRAME_H264_CONFIG = 0x07;
export const DESKTOP_FRAME_H264_CHUNK = 0x08;
export const DESKTOP_FRAME_HEVC_CONFIG = 0x09;
export const DESKTOP_FRAME_WS_URL = 0x0a;

export interface SessionSummary {
  session_id: string;
  host_id?: string | null;
  label: string;
  hostname: string;
  port: number;
  username: string;
  connected_at: string;
  kind: "ssh" | "local" | "rdp" | "vnc" | "stream" | string;
  desktop_width?: number | null;
  desktop_height?: number | null;
}

export interface TerminalOutputChunk {
  session_id: string;
  data_b64: string;
}

export interface TerminalExitEvent {
  session_id: string;
  reason: string;
}

export interface SftpEntry {
  name: string;
  path: string;
  is_dir: boolean;
  is_symlink: boolean;
  size: number;
  permissions: number | string;
  permissions_text?: string;
  mode_octal?: string;
  modified_at?: number | string | null;
}

export interface SftpDirListing {
  cwd: string;
  entries: SftpEntry[];
  truncated?: boolean;
  has_more?: boolean;
  search_query?: string | null;
  cursor_id?: string | null;
}

export interface SftpTransferProgress {
  session_id?: string | null;
  transfer_id: string;
  direction: "upload" | "download" | string;
  file_name: string;
  transferred_bytes: number;
  total_bytes: number;
  done: boolean;
}

export type SftpBatchDirection = "upload" | "download";

export interface SftpBatchItem {
  local_path: string;
  remote_path: string;
}

export interface SftpBatchResult {
  files_transferred: number;
  dirs_created: number;
  bytes_transferred: number;
  used_posix_tar: boolean;
  entries: SftpEntry[];
}

export interface ServerTelemetry {
  rtt_ms: number;
  os_name: string;
  hostname: string;
  cpu_percent?: number | null;
  mem_used_mb?: number | null;
  mem_total_mb?: number | null;
  disk_used_pct?: number | null;
  load_1m?: string | null;
  uptime_text?: string | null;
  available: boolean;
  desktop_protocol?: "rdp" | "vnc" | "stream" | string | null;
  desktop_port?: number | null;
  desktop_env_available?: boolean;
}

export type ConnectPhase =
  | "resolving"
  | "proxy_jump"
  | "tcp_connecting"
  | "handshake"
  | "authenticating"
  | "opening_shell"
  | string;

export interface ConnectPhaseEvent {
  connect_id: string;
  phase: ConnectPhase;
  detail?: string | null;
}

export interface StructuredIpcError {
  code: "HOST_KEY_UNKNOWN" | "HOST_KEY_MISMATCH" | "AUTH_FAILED" | "CANCELLED" | "ERROR";
  message: string;
  host?: string;
  port?: number;
  key_type?: string;
  fingerprint?: string;
  expected_fingerprint?: string;
  actual_fingerprint?: string;
}

export function parseIpcError(err: unknown): StructuredIpcError {
  const raw = typeof err === "string" ? err : err instanceof Error ? err.message : String(err);
  try {
    const parsed = JSON.parse(raw) as Partial<StructuredIpcError>;
    if (parsed && typeof parsed.code === "string" && typeof parsed.message === "string") {
      return parsed as StructuredIpcError;
    }
  } catch {
    // Plain error string
  }
  return { code: "ERROR", message: raw };
}

export interface LocalStreamPermissions {
  screen_recording: boolean;
  accessibility: boolean;
  agent_ready: boolean;
  supported: boolean;
  stable_signer?: boolean;
  signer_name?: string | null;
}

export interface TrustedPeer {
  pubkey_b64: string;
  device_id: string;
  device_name: string;
  trusted_at: string;
}

export interface ActiveIncomingPeerSession {
  id: string;
  controller_device_id: string;
  controller_name: string;
  transport: string;
  connected_at: string;
}

export interface PeerRuntimeStatus {
  device_id: string;
  formatted_device_id: string;
  device_name: string;
  pubkey_b64: string;
  fingerprint: string;
  host_enabled: boolean;
  allow_approval: boolean;
  has_access_password: boolean;
  relay_addr?: string | null;
  account_username?: string | null;
  has_relay_token: boolean;
  relay_connected: boolean;
  relay_error?: string | null;
  lan_listen_port?: number | null;
  lan_addrs: string[];
  active_incoming: ActiveIncomingPeerSession[];
  trusted_peers: TrustedPeer[];
  permissions: LocalStreamPermissions;
}

export interface PeerHostConfigUpdate {
  device_name?: string | null;
  host_enabled?: boolean | null;
  allow_approval?: boolean | null;
  access_password?: string | null;
  relay_addr?: string | null;
  relay_token?: string | null;
}

export interface DiscoveredPeer {
  device_id: string;
  device_name: string;
  pubkey_b64: string;
  fingerprint: string;
  os: string;
  arch: string;
  lan_addrs: string[];
  via_lan: boolean;
  via_tailscale?: boolean;
  via_relay: boolean;
  has_password: boolean;
  allow_approval: boolean;
  is_trusted: boolean;
  same_account?: boolean;
  account_tag?: string | null;
  last_seen_ms: number;
}

export interface PeerConnectRequest {
  target_device_id: string;
  target_name?: string | null;
  expected_pubkey_b64?: string | null;
  lan_addrs: string[];
  password?: string | null;
  request_trust: boolean;
  width: number;
  height: number;
  codec?: "hevc" | "h264" | string | null;
}

export interface IncomingApprovalEvent {
  request_id: string;
  controller_device_id: string;
  formatted_device_id: string;
  controller_name: string;
  controller_pubkey_b64: string;
  verification_code: string;
  transport: string;
}

export interface GithubDeviceStartResult {
  flow_id: string;
  user_code: string;
  verification_uri: string;
  expires_in: number;
  interval: number;
}

export type PeerGithubPollResponse =
  | { state: "pending"; interval: number }
  | { state: "completed"; status: PeerRuntimeStatus };
