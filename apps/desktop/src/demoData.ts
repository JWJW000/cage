import type {
  ActiveTunnelInfo,
  BastionSettings,
  CommandSnippet,
  ConnectRequest,
  HostProfile,
  LocalSshKeyInfo,
  ServerTelemetry,
  SessionSummary,
  SftpDirListing,
  SftpEntry,
  SshConfigHostInput,
  SshConfigRawDoc,
  TunnelSpec,
  UpdateCheckResult,
  UpdateProgressEvent,
  WorkspaceBootstrap,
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
    hostname: "192.168.50.12",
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
      default_user: "jw000",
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
      current_version: "0.1.0",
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
      username: "jw000",
      connected_at: new Date().toISOString(),
      kind: "local",
    };
    this.sessions.set(sid, summary);
    this.lineBuffers.set(sid, "");
    setTimeout(() => {
      this.emitText(sid, `\x1b[32mjw000@macbook\x1b[0m:\x1b[34m~\x1b[0m % `);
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

  disconnect(sessionId: string) {
    this.sessions.delete(sessionId);
    for (const [tid, t] of this.activeTunnels) {
      if (t.session_id === sessionId) {
        this.activeTunnels.delete(tid);
      }
    }
  }

  pollTelemetry(sessionId: string): ServerTelemetry {
    const sess = this.sessions.get(sessionId);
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
    };
  }

  sftpListDir(path: string): SftpDirListing {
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
    entries.sort((a, b) => (a.is_dir === b.is_dir ? a.name.localeCompare(b.name) : a.is_dir ? -1 : 1));
    return { cwd, entries };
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
    node.mode_octal = `0${(mode & 0o777).toString(8).padStart(3, "0")}`;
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
}

export const demoBackend = new DemoBackend();
