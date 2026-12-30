import {
  DESKTOP_FRAME_CLIPBOARD,
  DESKTOP_FRAME_RESIZE,
  DESKTOP_FRAME_RGBA_RECT,
  type ActiveTunnelInfo,
  type BastionSettings,
  type CommandSnippet,
  type ConnectRequest,
  type DesktopConnectRequest,
  type DesktopInputEvent,
  type DiscoveredPeer,
  type GithubDeviceStartResult,
  type HostProfile,
  type LocalSshKeyInfo,
  type LocalStreamPermissions,
  type PeerGithubPollResponse,
  type PeerHostConfigUpdate,
  type PeerRuntimeStatus,
  type ServerTelemetry,
  type SessionSummary,
  type SftpBatchDirection,
  type SftpBatchItem,
  type SftpBatchResult,
  type SftpDirListing,
  type SftpEntry,
  type SftpTransferProgress,
  type SshConfigHostInput,
  type SshConfigRawDoc,
  type TunnelSpec,
  type UpdateCheckResult,
  type UpdateProgressEvent,
  type WorkspaceBootstrap,
} from "./types";

export interface DemoFileNode {
  is_dir: boolean;
  permissions: string;
  mode_octal: string;
  content?: string;
  modified_at: string;
}

const DEMO_HOSTS: HostProfile[] = [
  {
    id: "demo-prod-api",
    name: "prod-api-01",
    hostname: "10.24.0.18",
    port: 22,
    username: "deploy",
    auth_kind: "key",
    identity_file: "~/.ssh/id_ed25519",
    proxy_jump: "bastion-edge",
    group: "生产环境",
    tags: ["api", "tokyo"],
    color: "green",
    startup_command: null,
    keepalive_secs: 20,
    source: "vault",
    last_connected_at: new Date(Date.now() - 18 * 60_000).toISOString(),
    has_saved_password: false,
  },
  {
    id: "demo-prod-db",
    name: "prod-postgres",
    hostname: "10.24.1.40",
    port: 2222,
    username: "postgres",
    auth_kind: "key",
    identity_file: "~/.ssh/id_ed25519",
    proxy_jump: "bastion-edge",
    group: "生产环境",
    tags: ["db"],
    color: "amber",
    startup_command: null,
    keepalive_secs: 20,
    source: "vault",
    last_connected_at: new Date(Date.now() - 2 * 3600_000).toISOString(),
    has_saved_password: false,
  },
  {
    id: "demo-gpu",
    name: "gpu-train-a100",
    protocol: "ssh",
    hostname: "198.51.100.12",
    port: 22,
    username: "mlops",
    auth_kind: "agent",
    identity_file: null,
    proxy_jump: null,
    group: "算力集群",
    tags: ["cuda"],
    color: "purple",
    startup_command: null,
    keepalive_secs: 20,
    source: "vault",
    last_connected_at: new Date(Date.now() - 86400_000).toISOString(),
    has_saved_password: true,
  },
  {
    id: "demo-win-rdp",
    name: "win-build-01",
    protocol: "rdp",
    hostname: "10.24.8.50",
    port: 3389,
    username: "Administrator",
    domain: "CORP",
    auth_kind: "password",
    identity_file: null,
    proxy_jump: "bastion-edge",
    desktop_width: 1280,
    desktop_height: 800,
    group: "桌面主机",
    tags: ["windows", "rdp"],
    color: "blue",
    startup_command: null,
    keepalive_secs: 20,
    source: "vault",
    last_connected_at: new Date(Date.now() - 42 * 60_000).toISOString(),
    has_saved_password: true,
  },
  {
    id: "demo-linux-vnc",
    name: "lab-ubuntu-gui",
    protocol: "vnc",
    hostname: "198.51.100.45",
    port: 5900,
    username: "demo",
    auth_kind: "password",
    identity_file: null,
    proxy_jump: "bastion-edge",
    desktop_width: 1280,
    desktop_height: 800,
    group: "桌面主机",
    tags: ["ubuntu", "vnc"],
    color: "amber",
    startup_command: null,
    keepalive_secs: 20,
    source: "vault",
    last_connected_at: new Date(Date.now() - 3 * 3600_000).toISOString(),
    has_saved_password: true,
  },
];

const DEMO_SSH_CONFIG: HostProfile[] = [
  {
    id: "sshcfg-bastion-edge",
    name: "bastion-edge",
    hostname: "203.0.113.14",
    port: 22,
    username: "ops",
    auth_kind: "key",
    identity_file: "~/.ssh/id_ed25519",
    proxy_jump: null,
    group: "SSH Config",
    tags: [],
    color: "blue",
    startup_command: null,
    keepalive_secs: 30,
    source: "ssh_config",
    last_connected_at: null,
    has_saved_password: false,
  },
  {
    id: "sshcfg-staging-web",
    name: "staging-web",
    hostname: "198.51.100.22",
    port: 22,
    username: "ubuntu",
    auth_kind: "auto",
    identity_file: "~/.ssh/id_ed25519",
    proxy_jump: null,
    group: "SSH Config",
    tags: [],
    color: "blue",
    startup_command: null,
    keepalive_secs: 30,
    source: "ssh_config",
    last_connected_at: null,
    has_saved_password: false,
  },
];

const DEMO_TUNNELS: TunnelSpec[] = [
  {
    id: "demo-tun-pg",
    name: "PostgreSQL 主库",
    host_id: "demo-prod-api",
    kind: "local",
    bind_host: "127.0.0.1",
    bind_port: 15432,
    target_host: "10.24.1.40",
    target_port: 5432,
    auto_start: true,
  },
  {
    id: "demo-tun-grafana",
    name: "Grafana 监控面板",
    host_id: "demo-prod-api",
    kind: "local",
    bind_host: "127.0.0.1",
    bind_port: 13000,
    target_host: "127.0.0.1",
    target_port: 3000,
    auto_start: false,
  },
  {
    id: "demo-tun-socks",
    name: "内网 SOCKS5 代理",
    host_id: "demo-prod-api",
    kind: "dynamic",
    bind_host: "127.0.0.1",
    bind_port: 10808,
    target_host: "",
    target_port: 0,
    auto_start: false,
  },
];

const DEMO_SNIPPETS: CommandSnippet[] = [
  {
    id: "snip-docker",
    name: "查看容器状态",
    group: "Docker",
    command: 'docker ps --format "table {{.Names}}\\t{{.Status}}\\t{{.Ports}}"',
    auto_enter: true,
  },
  {
    id: "snip-ports",
    name: "监听端口列表",
    group: "网络",
    command: "ss -tulpn || lsof -iTCP -sTCP:LISTEN -nP",
    auto_enter: true,
  },
  {
    id: "snip-disk",
    name: "磁盘占用 Top 15",
    group: "运维",
    command: "du -h --max-depth=1 . 2>/dev/null | sort -hr | head -n 15",
    auto_enter: true,
  },
  {
    id: "snip-nginx",
    name: "重载 Nginx 配置",
    group: "运维",
    command: "sudo nginx -t && sudo systemctl reload nginx",
    auto_enter: false,
  },
];

function createDemoFs(): Map<string, DemoFileNode> {
  const now = new Date().toISOString();
  return new Map<string, DemoFileNode>([
    ["/", { is_dir: true, permissions: "rwxr-xr-x", mode_octal: "0755", modified_at: now }],
    ["/etc", { is_dir: true, permissions: "rwxr-xr-x", mode_octal: "0755", modified_at: now }],
    ["/etc/nginx", { is_dir: true, permissions: "rwxr-xr-x", mode_octal: "0755", modified_at: now }],
    [
      "/etc/nginx/nginx.conf",
      {
        is_dir: false,
        permissions: "rw-r--r--",
        mode_octal: "0644",
        modified_at: now,
        content: `worker_processes auto;\nevents {\n  worker_connections 4096;\n}\n\nhttp {\n  upstream api_backend {\n    server 127.0.0.1:8080;\n    keepalive 64;\n  }\n\n  server {\n    listen 443 ssl http2;\n    server_name api.bastion.internal;\n    location / {\n      proxy_pass http://api_backend;\n    }\n  }\n}\n`,
      },
    ],
    ["/srv", { is_dir: true, permissions: "rwxr-xr-x", mode_octal: "0755", modified_at: now }],
    ["/srv/app", { is_dir: true, permissions: "rwxr-xr-x", mode_octal: "0755", modified_at: now }],
    [
      "/srv/app/docker-compose.yml",
      {
        is_dir: false,
        permissions: "rw-r--r--",
        mode_octal: "0644",
        modified_at: now,
        content: `services:\n  api:\n    image: ghcr.io/acme/api:v2.14.0\n    restart: unless-stopped\n    ports:\n      - "127.0.0.1:8080:8080"\n  redis:\n    image: redis:7-alpine\n    restart: unless-stopped\n`,
      },
    ],
    [
      "/srv/app/.env.example",
      {
        is_dir: false,
        permissions: "rw-------",
        mode_octal: "0600",
        modified_at: now,
        content: `RUST_LOG=info\nDATABASE_URL=postgres://10.24.1.40:5432/prod\nPORT=8080\n`,
      },
    ],
    [
      "/srv/app/deploy.sh",
      {
        is_dir: false,
        permissions: "rwxr-xr-x",
        mode_octal: "0755",
        modified_at: now,
        content: `#!/usr/bin/env bash\nset -euo pipefail\ndocker compose pull\ndocker compose up -d --remove-orphans\n`,
      },
    ],
  ]);
}

export class DemoBackend {
  vaultHosts: HostProfile[] = structuredClone(DEMO_HOSTS);
  sshConfigHosts: HostProfile[] = structuredClone(DEMO_SSH_CONFIG);
  tunnels: TunnelSpec[] = structuredClone(DEMO_TUNNELS);
  snippets: CommandSnippet[] = structuredClone(DEMO_SNIPPETS);
  localKeys: LocalSshKeyInfo[] = [
    {
      name: "id_ed25519",
      path: "~/.ssh/id_ed25519",
      pub_path: "~/.ssh/id_ed25519.pub",
      key_type: "ssh-ed25519",
      fingerprint: "SHA256:8xKpQ4vL2nT9bR7mJ3wC6yF1dS5hA0zE9uV4kX2nP8Q",
      encrypted: false,
      has_passphrase_hint: false,
      permissions_ok: true,
      managed: false,
    },
    {
      name: "id_rsa_legacy",
      path: "~/.ssh/id_rsa_legacy",
      pub_path: "~/.ssh/id_rsa_legacy.pub",
      key_type: "ssh-rsa",
      fingerprint: "SHA256:mN2bV9cX7zL4kJ1hG6fD3sA8pO5iU2yT0rE9wQ4mK1A",
      encrypted: true,
      has_passphrase_hint: true,
      permissions_ok: true,
      managed: false,
    },
  ];
  settings: BastionSettings = {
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
    auto_check_updates: false,
  };
  sessions: Map<string, SessionSummary> = new Map();
  desktopStates: Map<
    string,
    {
      protocol: string;
      label: string;
      hostname: string;
      username: string;
      width: number;
      height: number;
      cursorX: number;
      cursorY: number;
      clicks: number;
      typedText: string;
      cadTriggered: boolean;
      onFrame: (bytes: Uint8Array) => void;
    }
  > = new Map();
  activeTunnels: Map<string, ActiveTunnelInfo> = new Map();
  fs: Map<string, DemoFileNode> = createDemoFs();
  lineBuffers: Map<string, string> = new Map();
  onTermData: ((sessionId: string, text: string) => void) | null = null;
  onTermExit: ((sessionId: string, reason: string) => void) | null = null;

  bootstrap(): WorkspaceBootstrap {
    return {
      vault_hosts: structuredClone(this.vaultHosts),
      ssh_config_hosts: structuredClone(this.sshConfigHosts),
      tunnels: structuredClone(this.tunnels),
      snippets: structuredClone(this.snippets),
      local_keys: structuredClone(this.localKeys),
      settings: structuredClone(this.settings),
      ssh_agent_available: true,
      default_user: "demo",
    };
  }

  importSshKey(name: string, content: string): LocalSshKeyInfo {
    const trimmed = content.trim();
    if (!trimmed) {
      throw new Error(JSON.stringify({ code: "ERROR", message: "私钥内容不能为空" }));
    }
    if (trimmed.startsWith("ssh-ed25519 ") || trimmed.startsWith("ssh-rsa ")) {
      throw new Error(JSON.stringify({ code: "ERROR", message: "检测到公钥文件，请上传私钥文件" }));
    }
    if (!trimmed.includes("BEGIN ") || !trimmed.includes("PRIVATE KEY")) {
      throw new Error(JSON.stringify({ code: "ERROR", message: "无效的 SSH 私钥格式" }));
    }
    const cleanName = (name.trim().replace(/[^a-zA-Z0-9._-]/g, "_") || "imported.pem").slice(0, 64);
    const keyPath = `~/.config/bastion/keys/${cleanName}`;
    const info: LocalSshKeyInfo = {
      name: cleanName,
      path: keyPath,
      pub_path: null,
      key_type: trimmed.includes("RSA") ? "ssh-rsa" : "ssh-ed25519",
      fingerprint: "SHA256:ImportedDemoKeyFingerprint0123456789abcd",
      encrypted: trimmed.includes("ENCRYPTED"),
      has_passphrase_hint: trimmed.includes("ENCRYPTED"),
      permissions_ok: true,
      managed: true,
    };
    this.localKeys = [info, ...this.localKeys.filter((k) => k.path !== keyPath)];
    return structuredClone(info);
  }

  deleteManagedSshKey(path: string): boolean {
    const prev = this.localKeys.length;
    this.localKeys = this.localKeys.filter((k) => !(k.managed && k.path === path));
    return this.localKeys.length !== prev;
  }

  checkForUpdates(): UpdateCheckResult {
    return {
      current_version: "0.16.1",
      available: true,
      version: "0.2.0",
      date: new Date().toISOString(),
      notes: "优化终端输入与退格响应流畅度；新增应用内签名自动更新。",
    };
  }

  async installPendingUpdate(onProgress: (evt: UpdateProgressEvent) => void): Promise<void> {
    const total = 12_400_000;
    onProgress({ phase: "downloading", downloaded_bytes: 0, total_bytes: total });
    await new Promise((r) => setTimeout(r, 80));
    onProgress({ phase: "downloading", downloaded_bytes: Math.floor(total * 0.6), total_bytes: total });
    await new Promise((r) => setTimeout(r, 80));
    onProgress({ phase: "installing", downloaded_bytes: total, total_bytes: total });
    await new Promise((r) => setTimeout(r, 60));
    onProgress({ phase: "ready", downloaded_bytes: total, total_bytes: total });
  }

  connectSsh(req: ConnectRequest): SessionSummary {
    const sid = `demo-ssh-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const summary: SessionSummary = {
      session_id: sid,
      host_id: req.host_id ?? null,
      label: req.name || `${req.username}@${req.hostname}`,
      hostname: req.hostname,
      port: req.port,
      username: req.username,
      connected_at: new Date().toISOString(),
      kind: "ssh",
    };
    this.sessions.set(sid, summary);
    this.lineBuffers.set(sid, "");

    // Auto-start demo tunnels bound to host
    if (req.host_id) {
      for (const spec of this.tunnels.filter((t) => t.host_id === req.host_id && t.auto_start)) {
        if (!this.activeTunnels.has(spec.id)) {
          this.startTunnel(sid, spec);
        }
      }
    }

    setTimeout(() => {
      this.emitText(
        sid,
        `\x1b[38;5;75mBastion\x1b[0m · 已连接 ${req.username}@${req.hostname}:${req.port}\r\n` +
          `Linux ${summary.label} 6.8.0-49-generic x86_64 · Ubuntu 24.04.1 LTS\r\n\r\n` +
          `\x1b[32m${req.username}@${summary.label}\x1b[0m:\x1b[34m/srv/app\x1b[0m$ `,
      );
    }, 60);

    return summary;
  }

  openLocalShell(): SessionSummary {
    const sid = `demo-local-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const summary: SessionSummary = {
      session_id: sid,
      host_id: null,
      label: "本地 · zsh",
      hostname: "localhost",
      port: 0,
      username: "demo",
      connected_at: new Date().toISOString(),
      kind: "local",
    };
    this.sessions.set(sid, summary);
    this.lineBuffers.set(sid, "");
    setTimeout(() => {
      this.emitText(sid, `\x1b[32mdemo@macbook\x1b[0m:\x1b[34m~\x1b[0m % `);
    }, 40);
    return summary;
  }

  writeTerminal(sessionId: string, text: string) {
    const sess = this.sessions.get(sessionId);
    if (!sess) return;
    let buf = this.lineBuffers.get(sessionId) ?? "";
    const prompt =
      sess.kind === "local"
        ? `\x1b[32m${sess.username}@macbook\x1b[0m:\x1b[34m~\x1b[0m % `
        : `\x1b[32m${sess.username}@${sess.label}\x1b[0m:\x1b[34m/srv/app\x1b[0m$ `;

    for (const ch of text) {
      if (ch === "\r" || ch === "\n") {
        const cmd = buf.trim();
        buf = "";
        if (!cmd) {
          this.emitText(sessionId, `\r\n${prompt}`);
        } else if (cmd === "clear") {
          this.emitText(sessionId, `\x1b[2J\x1b[H${prompt}`);
        } else if (cmd === "exit") {
          this.emitText(sessionId, `\r\nlogout\r\n`);
          this.onTermExit?.(sessionId, "exit 0");
        } else if (cmd === "simulate-drop") {
          this.emitText(sessionId, `\r\nConnection reset by peer\r\n`);
          this.onTermExit?.(sessionId, "连接意外断开");
        } else if (cmd === "whoami") {
          this.emitText(sessionId, `\r\n${sess.username}\r\n${prompt}`);
        } else if (cmd.startsWith("ls")) {
          this.emitText(
            sessionId,
            `\r\n\x1b[34mnginx\x1b[0m  deploy.sh  docker-compose.yml  .env.example\r\n${prompt}`,
          );
        } else if (cmd.startsWith("docker ps")) {
          this.emitText(
            sessionId,
            `\r\nNAMES          STATUS          PORTS\r\nacme-api       Up 14 days      127.0.0.1:8080->8080/tcp\r\nacme-redis     Up 14 days      6379/tcp\r\n${prompt}`,
          );
        } else if (cmd.startsWith("echo ")) {
          this.emitText(sessionId, `\r\n${cmd.slice(5)}\r\n${prompt}`);
        } else {
          this.emitText(sessionId, `\r\n${cmd}: ok\r\n${prompt}`);
        }
      } else if (ch === "\x7f" || ch === "\b") {
        if (buf.length > 0) {
          buf = buf.slice(0, -1);
          this.emitText(sessionId, "\b \b");
        }
      } else if (ch === "\x15") {
        if (buf.length > 0) {
          this.emitText(sessionId, "\b \b".repeat(buf.length));
          buf = "";
        }
      } else if (ch === "\t") {
        const lastSpace = buf.lastIndexOf(" ");
        const token = lastSpace >= 0 ? buf.slice(lastSpace + 1) : buf;
        const candidates = [
          "deploy.sh",
          "docker-compose.yml",
          "nginx/",
          "ls",
          "cat",
          "docker",
          "whoami",
          "clear",
        ];
        const matches = candidates.filter((c) => c.startsWith(token) && c !== token);
        if (matches.length === 1) {
          const suffix = matches[0].slice(token.length);
          buf += suffix;
          this.emitText(sessionId, suffix);
        } else if (matches.length > 1) {
          this.emitText(sessionId, `\r\n${matches.join("  ")}\r\n${prompt}${buf}`);
        }
      } else if (ch === "\x01" || ch === "\x05" || ch === "\x0b") {
        // Ignore cursor navigation control chars in simple demo shell
      } else {
        buf += ch;
        this.emitText(sessionId, ch);
      }
    }
    this.lineBuffers.set(sessionId, buf);
  }

  private emitText(sessionId: string, text: string) {
    this.onTermData?.(sessionId, text);
  }

  private encodeResizeFrame(w: number, h: number): Uint8Array {
    const out = new Uint8Array(5);
    const dv = new DataView(out.buffer);
    out[0] = DESKTOP_FRAME_RESIZE;
    dv.setUint16(1, w, true);
    dv.setUint16(3, h, true);
    return out;
  }

  private encodeRgbaRectFrame(
    x: number,
    y: number,
    w: number,
    h: number,
    rgba: Uint8ClampedArray,
  ): Uint8Array {
    const out = new Uint8Array(9 + rgba.byteLength);
    const dv = new DataView(out.buffer);
    out[0] = DESKTOP_FRAME_RGBA_RECT;
    dv.setUint16(1, x, true);
    dv.setUint16(3, y, true);
    dv.setUint16(5, w, true);
    dv.setUint16(7, h, true);
    out.set(rgba, 9);
    return out;
  }

  private renderDemoDesktop(sessionId: string) {
    const st = this.desktopStates.get(sessionId);
    if (!st) return;
    const { width, height, protocol } = st;
    const isRdp = protocol === "rdp";

    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    // Wallpaper gradient
    const bg = ctx.createLinearGradient(0, 0, width, height);
    if (isRdp) {
      bg.addColorStop(0, "#0b1c36");
      bg.addColorStop(0.55, "#11325f");
      bg.addColorStop(1, "#0d2140");
    } else {
      bg.addColorStop(0, "#241126");
      bg.addColorStop(0.55, "#3d1838");
      bg.addColorStop(1, "#1e162e");
    }
    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, width, height);

    // Subtle geometric desktop accent
    ctx.fillStyle = isRdp ? "rgba(76, 154, 255, 0.14)" : "rgba(233, 84, 32, 0.16)";
    ctx.beginPath();
    ctx.arc(width * 0.78, height * 0.34, Math.min(width, height) * 0.32, 0, Math.PI * 2);
    ctx.fill();

    // Top bar (Ubuntu GNOME) or bottom taskbar (Windows 11)
    if (isRdp) {
      ctx.fillStyle = "rgba(15, 22, 34, 0.9)";
      ctx.fillRect(0, height - 44, width, 44);
      ctx.fillStyle = "rgba(255, 255, 255, 0.12)";
      ctx.fillRect(0, height - 44, width, 1);
      // Centered taskbar icons
      const cx = Math.floor(width / 2);
      ctx.fillStyle = "#38bdf8";
      ctx.fillRect(cx - 58, height - 31, 18, 18);
      ctx.fillStyle = "#fbbf24";
      ctx.fillRect(cx - 28, height - 31, 18, 18);
      ctx.fillStyle = "#4ade80";
      ctx.fillRect(cx + 2, height - 31, 18, 18);
      ctx.fillStyle = "#a78bfa";
      ctx.fillRect(cx + 32, height - 31, 18, 18);
      ctx.fillStyle = "#e2e8f0";
      ctx.font = '500 12px -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif';
      ctx.fillText("Windows 11 Pro · RDP", 16, height - 18);
      ctx.fillText(`${width}×${height}`, width - 86, height - 18);
    } else {
      ctx.fillStyle = "rgba(18, 18, 22, 0.92)";
      ctx.fillRect(0, 0, width, 30);
      ctx.fillStyle = "#f4f4f5";
      ctx.font = '500 12px -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif';
      ctx.fillText("Activities", 14, 19);
      ctx.fillText("Ubuntu 22.04 LTS · GNOME", Math.floor(width / 2) - 80, 19);
      ctx.fillText(`${width}×${height}`, width - 84, 19);
      // Left Ubuntu dock
      ctx.fillStyle = "rgba(18, 18, 22, 0.65)";
      ctx.fillRect(0, 30, 52, height - 30);
      const dockColors = ["#e95420", "#38bdf8", "#4ade80", "#facc15"];
      dockColors.forEach((c, idx) => {
        ctx.fillStyle = c;
        ctx.fillRect(12, 48 + idx * 46, 28, 28);
      });
    }

    // Main desktop app window
    const winW = Math.min(620, width - 140);
    const winH = Math.min(340, height - 150);
    const winX = Math.floor((width - winW) / 2);
    const winY = Math.floor((height - winH) / 2) - 10;

    ctx.fillStyle = "rgba(17, 20, 28, 0.94)";
    ctx.fillRect(winX, winY, winW, winH);
    ctx.strokeStyle = "rgba(255, 255, 255, 0.14)";
    ctx.lineWidth = 1;
    ctx.strokeRect(winX + 0.5, winY + 0.5, winW - 1, winH - 1);

    // Window title bar
    ctx.fillStyle = isRdp ? "#17263c" : "#281e2c";
    ctx.fillRect(winX, winY, winW, 34);
    ctx.fillStyle = "#f8fafc";
    ctx.font = '600 13px -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif';
    ctx.fillText(
      isRdp ? `${st.label} · Windows Remote Desktop` : `${st.label} · Ubuntu Desktop`,
      winX + 14,
      winY + 21,
    );

    // Window body telemetry & interactive echo
    ctx.fillStyle = "#94a3b8";
    ctx.font = '13px ui-monospace, "SF Mono", Menlo, monospace';
    ctx.fillText(`Host: ${st.username}@${st.hostname}`, winX + 18, winY + 64);
    ctx.fillText(`Protocol: ${protocol.toUpperCase()} · ${width}×${height}`, winX + 18, winY + 88);
    ctx.fillText(
      `Pointer: (${st.cursorX}, ${st.cursorY}) · Clicks: ${st.clicks}`,
      winX + 18,
      winY + 112,
    );

    // Interactive input echo box
    ctx.fillStyle = "#0b0f17";
    ctx.fillRect(winX + 18, winY + 134, winW - 36, 94);
    ctx.strokeStyle = "rgba(122, 162, 247, 0.35)";
    ctx.strokeRect(winX + 18.5, winY + 134.5, winW - 37, 93);
    ctx.fillStyle = "#7aa2f7";
    ctx.fillText("> Remote Input Echo", winX + 30, winY + 158);
    ctx.fillStyle = "#e2e8f0";
    const echoLine = st.typedText ? st.typedText.slice(-46) : "(click & type to test input)";
    ctx.fillText(echoLine, winX + 30, winY + 186);

    if (st.cadTriggered) {
      ctx.fillStyle = "rgba(239, 68, 68, 0.22)";
      ctx.fillRect(winX + 18, winY + 244, winW - 36, 36);
      ctx.strokeStyle = "rgba(239, 68, 68, 0.6)";
      ctx.strokeRect(winX + 18.5, winY + 244.5, winW - 37, 35);
      ctx.fillStyle = "#fca5a5";
      ctx.fillText("Ctrl+Alt+Del security attention sent", winX + 30, winY + 267);
    }

    // Cursor marker
    ctx.fillStyle = "#ffffff";
    ctx.strokeStyle = "#0f172a";
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.moveTo(st.cursorX, st.cursorY);
    ctx.lineTo(st.cursorX, st.cursorY + 14);
    ctx.lineTo(st.cursorX + 4, st.cursorY + 10);
    ctx.lineTo(st.cursorX + 10, st.cursorY + 11);
    ctx.closePath();
    ctx.fill();
    ctx.stroke();

    const img = ctx.getImageData(0, 0, width, height);
    st.onFrame(this.encodeRgbaRectFrame(0, 0, width, height, img.data));
  }

  connectDesktop(
    req: DesktopConnectRequest,
    onFrame: (bytes: Uint8Array) => void,
  ): SessionSummary {
    const rawProto = req.protocol.toLowerCase();
    const proto = rawProto === "stream" ? "stream" : rawProto === "vnc" ? "vnc" : "rdp";
    const width = Math.max(640, Math.min(2560, (req.width || 1280) & ~1));
    const height = Math.max(480, Math.min(1600, (req.height || 800) & ~1));
    const sid = `demo-${proto}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const summary: SessionSummary = {
      session_id: sid,
      host_id: req.host_id ?? null,
      label: req.name || `${req.username}@${req.hostname}`,
      hostname: req.hostname,
      port: req.port || (proto === "stream" ? 22 : proto === "vnc" ? 5900 : 3389),
      username: req.username,
      connected_at: new Date().toISOString(),
      kind: proto,
      desktop_width: width,
      desktop_height: height,
    };
    this.sessions.set(sid, summary);
    this.desktopStates.set(sid, {
      protocol: proto,
      label: summary.label,
      hostname: summary.hostname,
      username: summary.username,
      width,
      height,
      cursorX: Math.floor(width / 2),
      cursorY: Math.floor(height / 2),
      clicks: 0,
      typedText: "",
      cadTriggered: false,
      onFrame,
    });

    onFrame(this.encodeResizeFrame(width, height));
    this.renderDemoDesktop(sid);
    return summary;
  }

  sendDesktopInput(sessionId: string, event: DesktopInputEvent) {
    const st = this.desktopStates.get(sessionId);
    if (!st) return;
    switch (event.type) {
      case "mouse_move":
        st.cursorX = Math.max(0, Math.min(st.width - 1, event.x));
        st.cursorY = Math.max(0, Math.min(st.height - 1, event.y));
        break;
      case "mouse_button":
        st.cursorX = Math.max(0, Math.min(st.width - 1, event.x));
        st.cursorY = Math.max(0, Math.min(st.height - 1, event.y));
        if (event.pressed) {
          st.clicks += 1;
          this.renderDemoDesktop(sessionId);
        }
        break;
      case "key":
        if (event.pressed) {
          if (event.key === "Backspace") {
            st.typedText = st.typedText.slice(0, -1);
          } else if (event.key === "Enter") {
            st.typedText += " ↵ ";
          } else if (event.key.length === 1) {
            st.typedText += event.key;
          }
          this.renderDemoDesktop(sessionId);
        }
        break;
      case "unicode_text":
        st.typedText += event.text;
        this.renderDemoDesktop(sessionId);
        break;
      case "clipboard_text": {
        st.typedText += event.text;
        this.renderDemoDesktop(sessionId);
        const bytes = new TextEncoder().encode(event.text);
        const out = new Uint8Array(1 + bytes.length);
        out[0] = DESKTOP_FRAME_CLIPBOARD;
        out.set(bytes, 1);
        st.onFrame(out);
        break;
      }
      case "send_ctrl_alt_del":
        st.cadTriggered = !st.cadTriggered;
        this.renderDemoDesktop(sessionId);
        break;
      case "resize": {
        const w = Math.max(640, Math.min(2560, event.width & ~1));
        const h = Math.max(480, Math.min(1600, event.height & ~1));
        if (w !== st.width || h !== st.height) {
          st.width = w;
          st.height = h;
          st.onFrame(this.encodeResizeFrame(w, h));
          this.renderDemoDesktop(sessionId);
        }
        break;
      }
      case "refresh":
        this.renderDemoDesktop(sessionId);
        break;
      case "close":
        this.desktopStates.delete(sessionId);
        break;
      default:
        break;
    }
  }

  disconnect(sessionId: string) {
    this.sessions.delete(sessionId);
    this.desktopStates.delete(sessionId);
    for (const [tid, t] of this.activeTunnels) {
      if (t.session_id === sessionId) {
        this.activeTunnels.delete(tid);
      }
    }
  }

  pollTelemetry(sessionId: string): ServerTelemetry {
    const sess = this.sessions.get(sessionId);
    const hasLiveDesktop = sess?.label === "prod-api-01";
    return {
      rtt_ms: 16 + Math.floor(Math.random() * 6),
      os_name: "Linux",
      hostname: sess?.label ?? "prod-api-01",
      cpu_percent: 12.4 + Math.round(Math.random() * 60) / 10,
      mem_used_mb: 4280,
      mem_total_mb: 16384,
      disk_used_pct: 48,
      load_1m: "0.42",
      uptime_text: "14d 3h",
      available: true,
      desktop_protocol: hasLiveDesktop ? "vnc" : null,
      desktop_port: hasLiveDesktop ? 5900 : null,
      desktop_env_available: true,
    };
  }

  sftpListDir(path: string, limit = 2000, cursorId?: string | null): SftpDirListing {
    const cwd = path === "." || path === "" ? "/srv/app" : path.replace(/\/+$/, "") || "/";
    const entries: SftpEntry[] = [];
    const prefix = cwd === "/" ? "/" : `${cwd}/`;

    for (const [p, node] of this.fs.entries()) {
      if (p === cwd) continue;
      if (!p.startsWith(prefix)) continue;
      const rest = p.slice(prefix.length);
      if (rest.includes("/")) continue;
      entries.push({
        name: rest,
        path: p,
        is_dir: node.is_dir,
        is_symlink: false,
        size: node.content ? new TextEncoder().encode(node.content).length : 4096,
        permissions: node.permissions,
        mode_octal: node.mode_octal,
        modified_at: node.modified_at,
      });
    }
    entries.sort((a, b) =>
      a.is_dir === b.is_dir
        ? a.name.toLowerCase().localeCompare(b.name.toLowerCase())
        : a.is_dir
          ? -1
          : 1,
    );
    const cursorPrefix = `demo:${cwd}:`;
    const startOffset =
      cursorId && cursorId.startsWith(cursorPrefix)
        ? Math.max(0, Number.parseInt(cursorId.slice(cursorPrefix.length), 10) || 0)
        : 0;
    const slice = entries.slice(startOffset, startOffset + limit);
    const nextOffset = startOffset + slice.length;
    const hasMore = nextOffset < entries.length;
    return {
      cwd,
      entries: slice,
      truncated: hasMore || startOffset > 0,
      has_more: hasMore,
      cursor_id: hasMore ? `${cursorPrefix}${nextOffset}` : null,
    };
  }

  sftpSearchDir(path: string, query: string, limit = 300): SftpDirListing {
    const clean = query.trim();
    const base = this.sftpListDir(path, Number.MAX_SAFE_INTEGER);
    const q = clean.toLowerCase();
    const matched = base.entries.filter((e) => e.name.toLowerCase().includes(q));
    const truncated = matched.length > limit;
    return {
      cwd: base.cwd,
      entries: truncated ? matched.slice(0, limit) : matched,
      truncated,
      has_more: truncated,
      search_query: clean,
    };
  }

  sftpStatEntry(remotePath: string): SftpEntry {
    const clean = remotePath === "." || remotePath === "" ? "/srv/app" : remotePath.replace(/\/+$/, "") || "/";
    const node = this.fs.get(clean);
    if (!node) throw new Error(`路径不存在: ${clean}`);
    const name = clean === "/" ? "/" : clean.split("/").pop() || clean;
    return {
      name,
      path: clean,
      is_dir: node.is_dir,
      is_symlink: false,
      size: node.content ? new TextEncoder().encode(node.content).length : 4096,
      permissions: node.permissions,
      mode_octal: node.mode_octal,
      modified_at: node.modified_at,
    };
  }

  sftpReadText(remotePath: string): string {
    const node = this.fs.get(remotePath);
    if (!node || node.is_dir) throw new Error(`文件不存在: ${remotePath}`);
    return node.content ?? "";
  }

  sftpWriteText(remotePath: string, content: string) {
    const prev = this.fs.get(remotePath);
    this.fs.set(remotePath, {
      is_dir: false,
      permissions: prev?.permissions ?? "rw-r--r--",
      mode_octal: prev?.mode_octal ?? "0644",
      content,
      modified_at: new Date().toISOString(),
    });
  }

  sftpMkdir(remotePath: string) {
    this.fs.set(remotePath, {
      is_dir: true,
      permissions: "rwxr-xr-x",
      mode_octal: "0755",
      modified_at: new Date().toISOString(),
    });
  }

  sftpRename(oldPath: string, newPath: string) {
    const node = this.fs.get(oldPath);
    if (!node) throw new Error(`路径不存在: ${oldPath}`);
    this.fs.delete(oldPath);
    this.fs.set(newPath, node);
  }

  sftpDelete(remotePath: string) {
    this.fs.delete(remotePath);
    const prefix = `${remotePath}/`;
    for (const key of Array.from(this.fs.keys())) {
      if (key.startsWith(prefix)) this.fs.delete(key);
    }
  }

  sftpChmod(remotePath: string, mode: number) {
    const node = this.fs.get(remotePath);
    if (!node) return;
    const masked = mode & 0o777;
    node.mode_octal = `0${masked.toString(8).padStart(3, "0")}`;
    const bits: Array<[number, string]> = [
      [0o400, "r"],
      [0o200, "w"],
      [0o100, "x"],
      [0o040, "r"],
      [0o020, "w"],
      [0o010, "x"],
      [0o004, "r"],
      [0o002, "w"],
      [0o001, "x"],
    ];
    node.permissions = bits.map(([m, ch]) => ((masked & m) !== 0 ? ch : "-")).join("");
  }

  sftpUpload(
    sessionId: string,
    localPath: string,
    remotePath: string,
    onProgress?: (p: SftpTransferProgress) => void,
  ): number {
    const cleanRemote = remotePath.replace(/\/+$/, "") || "/srv/app/upload.bin";
    const now = new Date().toISOString();
    this.fs.set(cleanRemote, {
      is_dir: false,
      permissions: "rw-r--r--",
      mode_octal: "0644",
      content: "",
      modified_at: now,
    });
    const fileName = localPath.replace(/\\/g, "/").split("/").pop() || "file";
    onProgress?.({
      session_id: sessionId,
      transfer_id: `demo-up-${Date.now()}`,
      direction: "upload",
      file_name: fileName,
      transferred_bytes: 0,
      total_bytes: 0,
      done: true,
    });
    return 0;
  }

  sftpDownload(
    sessionId: string,
    remotePath: string,
    _localPath: string,
    onProgress?: (p: SftpTransferProgress) => void,
  ): number {
    const node = this.fs.get(remotePath);
    const bytes = node?.content ? new TextEncoder().encode(node.content).length : 0;
    const fileName = remotePath.split("/").pop() || "file";
    onProgress?.({
      session_id: sessionId,
      transfer_id: `demo-down-${Date.now()}`,
      direction: "download",
      file_name: fileName,
      transferred_bytes: bytes,
      total_bytes: bytes,
      done: true,
    });
    return bytes;
  }

  sftpTransferBatch(
    sessionId: string,
    direction: SftpBatchDirection,
    items: SftpBatchItem[],
    onProgress?: (p: SftpTransferProgress) => void,
  ): SftpBatchResult {
    const now = new Date().toISOString();
    const entries: SftpEntry[] = [];
    let bytesTransferred = 0;
    if (direction === "upload") {
      for (const item of items) {
        const cleanRemote = item.remote_path.replace(/\/+$/, "");
        if (!cleanRemote) continue;
        this.fs.set(cleanRemote, {
          is_dir: false,
          permissions: "rw-r--r--",
          mode_octal: "0644",
          content: "",
          modified_at: now,
        });
        const name = cleanRemote.split("/").pop() || "upload.bin";
        entries.push({
          name,
          path: cleanRemote,
          is_dir: false,
          is_symlink: false,
          size: 0,
          permissions: "rw-r--r--",
          mode_octal: "0644",
          modified_at: now,
        });
      }
    } else {
      for (const item of items) {
        const node = this.fs.get(item.remote_path);
        if (node?.content) {
          bytesTransferred += new TextEncoder().encode(node.content).length;
        }
      }
    }
    const label =
      items[0]?.remote_path.split("/").pop() ||
      items[0]?.local_path.replace(/\\/g, "/").split("/").pop() ||
      "batch";
    onProgress?.({
      session_id: sessionId,
      transfer_id: `demo-batch-${Date.now()}`,
      direction,
      file_name: label,
      transferred_bytes: bytesTransferred,
      total_bytes: bytesTransferred,
      done: true,
    });
    return {
      files_transferred: items.length,
      dirs_created: 0,
      bytes_transferred: bytesTransferred,
      used_posix_tar: false,
      entries,
    };
  }

  startTunnel(sessionId: string, spec: TunnelSpec): ActiveTunnelInfo {
    const info: ActiveTunnelInfo = {
      tunnel_id: spec.id,
      session_id: sessionId,
      name: spec.name,
      kind: spec.kind,
      bind_host: spec.bind_host,
      bind_port: spec.bind_port || 18080,
      target_host: spec.target_host,
      target_port: spec.target_port,
      active_connections: 1,
      bytes_up: 14_820,
      bytes_down: 184_320,
      started_at: new Date().toISOString(),
    };
    this.activeTunnels.set(spec.id, info);
    return info;
  }

  stopTunnel(tunnelId: string) {
    this.activeTunnels.delete(tunnelId);
  }

  upsertSshConfigHost(
    input: SshConfigHostInput,
    password?: string | null,
    clearPassword?: boolean,
  ) {
    const alias = input.alias.trim();
    const targetMatch = input.original_alias?.trim();
    const idx = this.sshConfigHosts.findIndex(
      (h) => h.name === (targetMatch || alias),
    );
    const prevSavedPw = idx >= 0 ? this.sshConfigHosts[idx].has_saved_password : false;
    const next: HostProfile = {
      id: `sshcfg:${alias}`,
      name: alias,
      hostname: input.hostname.trim(),
      port: input.port || 22,
      username: input.username.trim() || "root",
      auth_kind: input.identity_file ? "key" : "auto",
      identity_file: input.identity_file?.trim() || null,
      proxy_jump: input.proxy_jump?.trim() || null,
      group: "SSH Config",
      tags: [],
      color: "blue",
      startup_command: null,
      keepalive_secs: input.keepalive_secs || 20,
      forward_agent:
        input.forward_agent ?? (idx >= 0 ? Boolean(this.sshConfigHosts[idx].forward_agent) : false),
      source: "ssh_config",
      config_file: input.config_file || "~/.ssh/config",
      last_connected_at: null,
      has_saved_password: clearPassword ? false : password ? true : prevSavedPw,
    };
    if (idx >= 0) this.sshConfigHosts[idx] = next;
    else this.sshConfigHosts.push(next);
  }

  deleteSshConfigHost(alias: string): boolean {
    const before = this.sshConfigHosts.length;
    this.sshConfigHosts = this.sshConfigHosts.filter((h) => h.name !== alias);
    return this.sshConfigHosts.length < before;
  }

  readSshConfigRaw(): SshConfigRawDoc {
    const blocks = this.sshConfigHosts.map((h) => {
      const lines = [
        `Host ${h.name}`,
        `    HostName ${h.hostname}`,
        `    User ${h.username}`,
      ];
      if (h.port !== 22) lines.push(`    Port ${h.port}`);
      if (h.identity_file) lines.push(`    IdentityFile ${h.identity_file}`);
      if (h.proxy_jump) lines.push(`    ProxyJump ${h.proxy_jump}`);
      if (h.forward_agent) lines.push("    ForwardAgent yes");
      return lines.join("\n");
    });
    return {
      path: "~/.ssh/config",
      content: `${blocks.join("\n\n")}\n`,
    };
  }

  writeSshConfigRaw(content: string) {
    const parsed: HostProfile[] = [];
    let cur: HostProfile | null = null;
    for (const rawLine of content.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      const m = line.match(/^(\S+)[\s=]+(.+)$/);
      if (!m) continue;
      const key = m[1].toLowerCase();
      const val = m[2].trim().replace(/^"|"$/g, "");
      if (key === "host") {
        if (cur) parsed.push(cur);
        const alias = val.split(/\s+/)[0];
        if (!alias || alias.includes("*")) {
          cur = null;
        } else {
          cur = {
            id: `sshcfg:${alias}`,
            name: alias,
            hostname: alias,
            port: 22,
            username: "root",
            auth_kind: "auto",
            identity_file: null,
            proxy_jump: null,
            group: "SSH Config",
            tags: [],
            color: "blue",
            startup_command: null,
            keepalive_secs: 20,
            forward_agent: false,
            source: "ssh_config",
            config_file: "~/.ssh/config",
            last_connected_at: null,
            has_saved_password: false,
          };
        }
      } else if (cur) {
        if (key === "hostname") cur.hostname = val;
        else if (key === "user") cur.username = val;
        else if (key === "port") cur.port = Number.parseInt(val, 10) || 22;
        else if (key === "identityfile") {
          cur.identity_file = val;
          cur.auth_kind = "key";
        } else if (key === "proxyjump") cur.proxy_jump = val;
        else if (key === "forwardagent") {
          cur.forward_agent = val.toLowerCase() === "yes" || val.toLowerCase() === "true";
        }
      }
    }
    if (cur) parsed.push(cur);
    this.sshConfigHosts = parsed;
  }

  peerStatus: PeerRuntimeStatus = {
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
    lan_addrs: ["198.51.100.48"],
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

  discoveredPeers: DiscoveredPeer[] = [
    {
      device_id: "739204815",
      device_name: "Mac mini",
      pubkey_b64: "demo-macmini-pubkey",
      fingerprint: "98f7e6d5c4b3a210",
      os: "macOS",
      arch: "aarch64",
      lan_addrs: ["198.51.100.117:21118"],
      via_lan: true,
      via_relay: true,
      has_password: true,
      allow_approval: true,
      is_trusted: false,
      last_seen_ms: Date.now(),
    },
  ];

  githubPollCount = 0;

  getPeerStatus(): PeerRuntimeStatus {
    return structuredClone(this.peerStatus);
  }

  updatePeerConfig(patch: PeerHostConfigUpdate): PeerRuntimeStatus {
    if (patch.device_name != null && patch.device_name.trim()) {
      this.peerStatus.device_name = patch.device_name.trim();
    }
    if (patch.host_enabled != null) {
      this.peerStatus.host_enabled = patch.host_enabled;
      this.peerStatus.lan_listen_port = patch.host_enabled ? 21118 : null;
    }
    if (patch.allow_approval != null) {
      this.peerStatus.allow_approval = patch.allow_approval;
    }
    if (patch.access_password != null) {
      this.peerStatus.has_access_password = patch.access_password.trim().length > 0;
    }
    if (patch.relay_addr != null) {
      const cleaned = patch.relay_addr.trim();
      this.peerStatus.relay_addr = cleaned
        ? cleaned.includes(":")
          ? cleaned
          : `${cleaned}:24433`
        : null;
      this.peerStatus.relay_connected = Boolean(
        this.peerStatus.host_enabled && this.peerStatus.relay_addr,
      );
    }
    if (patch.relay_token != null) {
      this.peerStatus.has_relay_token = patch.relay_token.trim().length > 0;
    }
    return structuredClone(this.peerStatus);
  }

  discoverPeers(): DiscoveredPeer[] {
    return structuredClone(this.discoveredPeers);
  }

  revokeTrustedPeer(pubkeyB64: string): PeerRuntimeStatus {
    this.peerStatus.trusted_peers = this.peerStatus.trusted_peers.filter(
      (p) => p.pubkey_b64 !== pubkeyB64,
    );
    return structuredClone(this.peerStatus);
  }

  disconnectIncomingPeers(): number {
    const n = this.peerStatus.active_incoming.length;
    this.peerStatus.active_incoming = [];
    return n;
  }

  requestLocalStreamPermissions(): LocalStreamPermissions {
    return {
      screen_recording: true,
      accessibility: true,
      agent_ready: true,
      supported: true,
      stable_signer: this.peerStatus.permissions.stable_signer ?? false,
      signer_name: this.peerStatus.permissions.signer_name ?? null,
    };
  }

  setupLocalStreamSigner(): LocalStreamPermissions {
    this.peerStatus.permissions = {
      ...this.peerStatus.permissions,
      stable_signer: true,
      signer_name: "BastionStream Local Signer",
    };
    return structuredClone(this.peerStatus.permissions);
  }

  peerAccountRegister(
    relayAddr: string,
    username: string,
    password: string,
  ): PeerRuntimeStatus {
    const cleanedAddr = relayAddr.trim();
    const normUser = username.trim().toLowerCase();
    if (!cleanedAddr) throw new Error("请输入有效的中继服务器地址");
    if (normUser.length < 3) throw new Error("账号长度需在 3 到 48 个字符之间");
    if (password.length < 6) throw new Error("账号密码至少 6 位");
    this.peerStatus.relay_addr = cleanedAddr.includes(":")
      ? cleanedAddr
      : `${cleanedAddr}:24433`;
    this.peerStatus.account_username = normUser;
    this.peerStatus.host_enabled = true;
    this.peerStatus.relay_connected = true;
    this.peerStatus.lan_listen_port = 21118;
    for (const p of this.discoveredPeers) {
      p.same_account = true;
      p.is_trusted = true;
    }
    return structuredClone(this.peerStatus);
  }

  peerAccountLogout(): PeerRuntimeStatus {
    this.peerStatus.account_username = null;
    for (const p of this.discoveredPeers) {
      p.same_account = false;
      p.is_trusted = false;
    }
    return structuredClone(this.peerStatus);
  }

  peerGithubDeviceStart(relayAddr: string): GithubDeviceStartResult {
    const cleanedAddr = relayAddr.trim();
    if (!cleanedAddr) throw new Error("请输入有效的中继服务器地址");
    this.githubPollCount = 0;
    return {
      flow_id: `demo-gh-${Date.now()}`,
      user_code: "BSTN-2026",
      verification_uri: "https://github.com/login/device",
      expires_in: 900,
      interval: 1,
    };
  }

  peerGithubDevicePoll(relayAddr: string): PeerGithubPollResponse {
    this.githubPollCount += 1;
    if (this.githubPollCount < 2) {
      return { state: "pending", interval: 1 };
    }
    const cleanedAddr = relayAddr.trim();
    this.peerStatus.relay_addr = cleanedAddr.includes(":")
      ? cleanedAddr
      : `${cleanedAddr}:24433`;
    this.peerStatus.account_username = "@octocat";
    this.peerStatus.host_enabled = true;
    this.peerStatus.relay_connected = true;
    this.peerStatus.lan_listen_port = 21118;
    for (const p of this.discoveredPeers) {
      p.same_account = true;
      p.is_trusted = true;
    }
    return { state: "completed", status: structuredClone(this.peerStatus) };
  }
}

export const demoBackend = new DemoBackend();
