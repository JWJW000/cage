import type {
  CheckpointDiffResult,
  CheckpointItem,
  HandoffLaunchOptions,
  HandoffLaunchResult,
  SessionReplayReport,
  TrayPopoverState,
  WorkbenchBundle,
  WorktreeDiffReport,
  WorktreeDispatchOptions,
  WorktreeDispatchResult,
  WorktreeFileCompareReport,
  WorktreeLandOptions,
  WorktreeLandPreview,
  WorktreeLandResult,
} from "./types";

const nowIso = () => new Date().toISOString();
const plusSecsIso = (secs: number) => new Date(Date.now() + secs * 1000).toISOString();
const minusMinsIso = (mins: number) => new Date(Date.now() - mins * 60_000).toISOString();

const DEMO_REPOS_ROOT = "/Users/dev/code";

function createInitialBundle(): WorkbenchBundle {
  return {
    snapshot: {
      generated_at: nowIso(),
      worktrees: {
        generated_at: nowIso(),
        total_repos: 2,
        multi_worktree_repos: 1,
        total_worktrees: 4,
        collision_count: 1,
        critical_collisions: 1,
        missing_env_count: 0,
        prunable_count: 0,
        total_bloat_bytes: 0,
        collisions: [
          {
            repo_name: "acme-api",
            repo_common_dir: `${DEMO_REPOS_ROOT}/acme-api/.git`,
            severity: "critical",
            kind: "same_file",
            file_path: "src/auth/oauth.ts",
            related_file_path: null,
            worktrees: ["agent/oauth-pkce", "fix/token-refresh"],
            worktree_paths: [
              `${DEMO_REPOS_ROOT}/acme-api/.worktrees/agent-oauth-pkce`,
              `${DEMO_REPOS_ROOT}/acme-api/.worktrees/fix-token-refresh`,
            ],
            agents: ["Claude Code", "Codex"],
            detail: "2 个并行分支同时修改 src/auth/oauth.ts",
          },
        ],
        repos: [
          {
            repo_name: "acme-api",
            common_dir: `${DEMO_REPOS_ROOT}/acme-api/.git`,
            main_worktree_path: `${DEMO_REPOS_ROOT}/acme-api`,
            total_bloat_bytes: 0,
            collisions: [
              {
                repo_name: "acme-api",
                repo_common_dir: `${DEMO_REPOS_ROOT}/acme-api/.git`,
                severity: "critical",
                kind: "same_file",
                file_path: "src/auth/oauth.ts",
                related_file_path: null,
                worktrees: ["agent/oauth-pkce", "fix/token-refresh"],
                worktree_paths: [
                  `${DEMO_REPOS_ROOT}/acme-api/.worktrees/agent-oauth-pkce`,
                  `${DEMO_REPOS_ROOT}/acme-api/.worktrees/fix-token-refresh`,
                ],
                agents: ["Claude Code", "Codex"],
                detail: "2 个并行分支同时修改 src/auth/oauth.ts",
              },
            ],
            worktrees: [
              {
                path: `${DEMO_REPOS_ROOT}/acme-api`,
                name: "acme-api",
                branch: "main",
                head_short: "a18c4d2",
                base_branch: "main",
                ahead_count: 0,
                behind_count: 0,
                is_main: true,
                is_detached: false,
                is_locked: false,
                is_prunable: false,
                is_merged: false,
                is_stale_clean: false,
                dirty_files: [],
                dirty_count: 0,
                colliding_files: [],
                missing_env_files: [],
                bloat_bytes: 0,
                last_commit_at: minusMinsIso(52),
                active_sessions: [],
                active_ports: [{ port: 3000, framework: "Node", pid: 41203, memory_bytes: 148_000_000 }],
                safe_to_prune: false,
                prune_block_reason: null,
              },
              {
                path: `${DEMO_REPOS_ROOT}/acme-api/.worktrees/agent-oauth-pkce`,
                name: "agent-oauth-pkce",
                branch: "agent/oauth-pkce",
                head_short: "f42e901",
                base_branch: "main",
                ahead_count: 3,
                behind_count: 0,
                is_main: false,
                is_detached: false,
                is_locked: false,
                is_prunable: false,
                is_merged: false,
                is_stale_clean: false,
                dirty_files: ["src/auth/oauth.ts", "src/auth/pkce.ts", "tests/oauth.test.ts"],
                dirty_count: 3,
                colliding_files: ["src/auth/oauth.ts"],
                missing_env_files: [],
                bloat_bytes: 0,
                last_commit_at: minusMinsIso(4),
                active_sessions: [
                  {
                    id: "claude-91a4b2",
                    agent_id: "claude",
                    agent_name: "Claude Code",
                    state: "working",
                    pid: 52108,
                    last_tool: "Edit",
                    session_cost_usd: 0.42,
                  },
                ],
                active_ports: [{ port: 3001, framework: "Vite", pid: 52340, memory_bytes: 112_000_000 }],
                safe_to_prune: false,
                prune_block_reason: "存在未提交改动",
              },
              {
                path: `${DEMO_REPOS_ROOT}/acme-api/.worktrees/fix-token-refresh`,
                name: "fix-token-refresh",
                branch: "fix/token-refresh",
                head_short: "90bc73a",
                base_branch: "main",
                ahead_count: 1,
                behind_count: 1,
                is_main: false,
                is_detached: false,
                is_locked: false,
                is_prunable: false,
                is_merged: false,
                is_stale_clean: false,
                dirty_files: ["src/auth/oauth.ts", "src/http/retry.ts"],
                dirty_count: 2,
                colliding_files: ["src/auth/oauth.ts"],
                missing_env_files: [],
                bloat_bytes: 0,
                last_commit_at: minusMinsIso(9),
                active_sessions: [
                  {
                    id: "codex-38f210",
                    agent_id: "codex",
                    agent_name: "Codex",
                    state: "waiting_approval",
                    pid: 54911,
                    last_tool: "Bash",
                    session_cost_usd: 0.19,
                  },
                ],
                active_ports: [{ port: 3002, framework: "Node", pid: 54980, memory_bytes: 94_000_000 }],
                safe_to_prune: false,
                prune_block_reason: "存在未提交改动",
              },
            ],
          },
          {
            repo_name: "web-console",
            common_dir: `${DEMO_REPOS_ROOT}/web-console/.git`,
            main_worktree_path: `${DEMO_REPOS_ROOT}/web-console`,
            total_bloat_bytes: 0,
            collisions: [],
            worktrees: [
              {
                path: `${DEMO_REPOS_ROOT}/web-console`,
                name: "web-console",
                branch: "main",
                head_short: "6c31f0a",
                base_branch: "main",
                ahead_count: 0,
                behind_count: 0,
                is_main: true,
                is_detached: false,
                is_locked: false,
                is_prunable: false,
                is_merged: false,
                is_stale_clean: false,
                dirty_files: [],
                dirty_count: 0,
                colliding_files: [],
                missing_env_files: [],
                bloat_bytes: 0,
                last_commit_at: minusMinsIso(180),
                active_sessions: [],
                active_ports: [],
                safe_to_prune: false,
                prune_block_reason: null,
              },
            ],
          },
        ],
      },
      live_sessions: {
        generated_at: nowIso(),
        working_count: 1,
        waiting_count: 1,
        stalled_count: 0,
        total_count: 2,
        sessions: [
          {
            id: "claude-91a4b2",
            agent_id: "claude",
            agent_name: "Claude Code",
            project_name: "agent-oauth-pkce",
            project_path: `${DEMO_REPOS_ROOT}/acme-api/.worktrees/agent-oauth-pkce`,
            state: "working",
            model: "claude-sonnet-4-6",
            last_tool: "Edit",
            git_branch: "agent/oauth-pkce",
            attention_message: null,
            last_activity_at: nowIso(),
            active_duration_secs: 420,
            idle_secs: 4,
            turns: 14,
            context_tokens: 68_400,
            context_limit_tokens: 200_000,
            context_pct: 34,
            pid: 52108,
            start_time: null,
            memory_bytes: 214_000_000,
            session_cost_usd: 0.42,
            cache_hit_pct: 86,
            transcript_path: null,
          },
          {
            id: "codex-38f210",
            agent_id: "codex",
            agent_name: "Codex",
            project_name: "fix-token-refresh",
            project_path: `${DEMO_REPOS_ROOT}/acme-api/.worktrees/fix-token-refresh`,
            state: "waiting_approval",
            model: "gpt-5.4",
            last_tool: "Bash",
            git_branch: "fix/token-refresh",
            attention_message: "等待确认 pnpm test --filter auth",
            last_activity_at: nowIso(),
            active_duration_secs: 280,
            idle_secs: 18,
            turns: 8,
            context_tokens: 41_200,
            context_limit_tokens: 200_000,
            context_pct: 21,
            pid: 54911,
            start_time: null,
            memory_bytes: 162_000_000,
            session_cost_usd: 0.19,
            cache_hit_pct: 79,
            transcript_path: null,
          },
        ],
      },
      ports: [
        { port: 3000, pid: 41203, process_name: "node", framework: "Node", memory_bytes: 148_000_000, cwd: `${DEMO_REPOS_ROOT}/acme-api`, command: "node dist/server.js", is_dev: true },
        { port: 3001, pid: 52340, process_name: "vite", framework: "Vite", memory_bytes: 112_000_000, cwd: `${DEMO_REPOS_ROOT}/acme-api/.worktrees/agent-oauth-pkce`, command: "vite --port 3001", is_dev: true },
        { port: 3002, pid: 54980, process_name: "node", framework: "Node", memory_bytes: 94_000_000, cwd: `${DEMO_REPOS_ROOT}/acme-api/.worktrees/fix-token-refresh`, command: "node dist/server.js --port 3002", is_dev: true },
      ],
      coding_agents: [
        { id: "claude", name: "Claude Code", cli_bin: "claude", resolved_path: "/opt/homebrew/bin/claude", installed: true, supports_prompt_launch: true, supports_resume: true },
        { id: "codex", name: "Codex", cli_bin: "codex", resolved_path: "/opt/homebrew/bin/codex", installed: true, supports_prompt_launch: true, supports_resume: true },
        { id: "gemini", name: "Gemini CLI", cli_bin: "gemini", resolved_path: "/opt/homebrew/bin/gemini", installed: true, supports_prompt_launch: true, supports_resume: false },
        { id: "opencode", name: "OpenCode", cli_bin: "opencode", resolved_path: null, installed: false, supports_prompt_launch: true, supports_resume: true },
      ],
      terminals: [
        { id: "ghostty", name: "Ghostty", kind: "terminal", bundle_id: "com.mitchellh.ghostty", app_path: "/Applications/Ghostty.app" },
        { id: "iterm2", name: "iTerm2", kind: "terminal", bundle_id: "com.googlecode.iterm2", app_path: "/Applications/iTerm.app" },
        { id: "terminal", name: "Terminal", kind: "terminal", bundle_id: "com.apple.Terminal", app_path: "/System/Applications/Utilities/Terminal.app" },
      ],
      agent_hooks: [
        { agent_id: "claude", agent_name: "Claude Code", config_path: "~/.claude/settings.json", installed: true, detail: "已接入" },
        { agent_id: "codex", agent_name: "Codex", config_path: "~/.codex/hooks.json", installed: true, detail: "已接入" },
        { agent_id: "gemini", agent_name: "Gemini CLI", config_path: "~/.gemini/settings.json", installed: false, detail: "未启用" },
        { agent_id: "cursor", agent_name: "Cursor", config_path: "~/.cursor/hooks.json", installed: false, detail: "未启用" },
      ],
      attention_events: [],
      config: {
        pinned_repos: [`${DEMO_REPOS_ROOT}/acme-api`, `${DEMO_REPOS_ROOT}/web-console`],
        default_agent: "claude",
        default_sandbox_profile: "off",
        default_land_strategy: "squash",
        preferred_terminal: "ghostty",
        notify_on_guard_block: true,
        rule_overrides: {},
        custom_rules: [],
        trusted_dirs: [],
        interactive_approval: true,
        approval_timeout_secs: 55,
        notify_filter: "all",
        notify_sound: true,
        auto_checkpoint_mode: "risky",
        auto_checkpoint_keep: 30,
      },
      autostart_enabled: true,
    },
    pending_approvals: [
      {
        request_id: "demo-appr-001",
        agent: "Codex",
        project: "fix-token-refresh",
        cwd: `${DEMO_REPOS_ROOT}/acme-api/.worktrees/fix-token-refresh`,
        tool_name: "Bash",
        summary: "pnpm test --filter auth --runInBand",
        rule_verdict: "warn",
        created_at: nowIso(),
        expires_at: plusSecsIso(52),
      },
    ],
    approval_bridge: {
      online: true,
      socket_path: "~/.config/cage/approval.sock",
      last_error: null,
    },
  };
}

let state: WorkbenchBundle = createInitialBundle();

const demoDiffs: Record<string, WorktreeDiffReport> = {
  [`${DEMO_REPOS_ROOT}/acme-api/.worktrees/agent-oauth-pkce`]: {
    worktree_path: `${DEMO_REPOS_ROOT}/acme-api/.worktrees/agent-oauth-pkce`,
    branch: "agent/oauth-pkce",
    base_ref: "main",
    total_files: 3,
    total_additions: 58,
    total_deletions: 7,
    truncated_total: false,
    secret_scan: { repo_path: `${DEMO_REPOS_ROOT}/acme-api/.worktrees/agent-oauth-pkce`, scanned_files: 3, findings: [], passed: true },
    files: [
      {
        path: "src/auth/oauth.ts",
        status: "M",
        additions: 19,
        deletions: 5,
        is_binary: false,
        truncated: false,
        patch: `@@ -14,10 +14,24 @@ export async function exchangeCode(params: ExchangeInput) {
-  const body = new URLSearchParams({
-    grant_type: "authorization_code",
-    code: params.code,
-    client_id: params.clientId,
-  });
+  if (!params.codeVerifier) {
+    throw new AuthError("PKCE code_verifier is required");
+  }
+  const body = new URLSearchParams({
+    grant_type: "authorization_code",
+    code: params.code,
+    client_id: params.clientId,
+    code_verifier: params.codeVerifier,
+  });
   const res = await fetch(params.tokenEndpoint, { method: "POST", body });
   return parseTokenPayload(res);
 }`,
      },
      {
        path: "src/auth/pkce.ts",
        status: "A",
        additions: 27,
        deletions: 0,
        is_binary: false,
        truncated: false,
        patch: `@@ -0,0 +1,27 @@
+import { createHash, randomBytes } from "node:crypto";
+
+export function createPkcePair() {
+  const verifier = randomBytes(32).toString("base64url");
+  const challenge = createHash("sha256").update(verifier).digest("base64url");
+  return { verifier, challenge, method: "S256" as const };
+}`,
      },
      {
        path: "tests/oauth.test.ts",
        status: "M",
        additions: 12,
        deletions: 2,
        is_binary: false,
        truncated: false,
        patch: `@@ -8,5 +8,15 @@ describe("oauth exchange", () => {
+  it("attaches PKCE code_verifier on token exchange", async () => {
+    const pair = createPkcePair();
+    expect(pair.challenge).not.toEqual(pair.verifier);
+  });`,
      },
    ],
  },
  [`${DEMO_REPOS_ROOT}/acme-api/.worktrees/fix-token-refresh`]: {
    worktree_path: `${DEMO_REPOS_ROOT}/acme-api/.worktrees/fix-token-refresh`,
    branch: "fix/token-refresh",
    base_ref: "main",
    total_files: 2,
    total_additions: 28,
    total_deletions: 4,
    truncated_total: false,
    secret_scan: { repo_path: `${DEMO_REPOS_ROOT}/acme-api/.worktrees/fix-token-refresh`, scanned_files: 2, findings: [], passed: true },
    files: [
      {
        path: "src/auth/oauth.ts",
        status: "M",
        additions: 11,
        deletions: 3,
        is_binary: false,
        truncated: false,
        patch: `@@ -19,7 +19,15 @@ export async function exchangeCode(params: ExchangeInput) {
-  const res = await fetch(params.tokenEndpoint, { method: "POST", body });
-  return parseTokenPayload(res);
+  return withBackoff(3, async () => {
+    const res = await fetch(params.tokenEndpoint, { method: "POST", body });
+    if (res.status === 429 || res.status >= 500) {
+      throw new RetryableError(res.status);
+    }
+    return parseTokenPayload(res);
+  });
 }`,
      },
      {
        path: "src/http/retry.ts",
        status: "A",
        additions: 17,
        deletions: 1,
        is_binary: false,
        truncated: false,
        patch: `@@ -0,0 +1,17 @@
+export async function withBackoff<T>(attempts: number, fn: () => Promise<T>): Promise<T> {
+  let lastErr: unknown;
+  for (let i = 0; i < attempts; i++) {
+    try { return await fn(); } catch (err) { lastErr = err; }
+  }
+  throw lastErr;
+}`,
      },
    ],
  },
};

const demoCheckpoints: Record<string, CheckpointItem[]> = {
  [`${DEMO_REPOS_ROOT}/acme-api/.worktrees/agent-oauth-pkce`]: [
    {
      id: "ckpt-114208-01",
      ref_name: "refs/cage/checkpoints/ckpt-114208-01",
      commit_sha: "77a19e2c",
      tree_sha: "39bc1102",
      label: "dispatch:agent/oauth-pkce",
      agent: "auto",
      branch: "agent/oauth-pkce",
      head_sha: "f42e901",
      changed_files: 0,
      created_at: minusMinsIso(22),
    },
    {
      id: "ckpt-115510-02",
      ref_name: "refs/cage/checkpoints/ckpt-115510-02",
      commit_sha: "e8c4011d",
      tree_sha: "a91103fe",
      label: "PKCE 核心完成前",
      agent: "manual",
      branch: "agent/oauth-pkce",
      head_sha: "f42e901",
      changed_files: 2,
      created_at: minusMinsIso(8),
    },
  ],
};

export const demoBackend = {
  getWorkbenchBundle(): WorkbenchBundle {
    return structuredClone(state);
  },

  getTrayPopoverState(): TrayPopoverState {
    const snap = state.snapshot;
    return {
      summary: {
        active_sessions: snap.live_sessions.working_count,
        attention_sessions: snap.live_sessions.waiting_count + snap.live_sessions.stalled_count,
        total_worktrees: snap.worktrees.total_worktrees,
        collision_count: snap.worktrees.collision_count,
        dev_port_count: snap.ports.length,
        unacked_attention_count: snap.attention_events.filter((e) => !e.acknowledged).length,
        latest_attention_event: snap.attention_events[0] ?? null,
        config: snap.config,
      },
      worktrees: structuredClone(snap.worktrees),
      live_sessions: structuredClone(snap.live_sessions),
      attention_events: structuredClone(snap.attention_events),
      pending_approvals: structuredClone(state.pending_approvals),
      dev_ports: structuredClone(snap.ports),
    };
  },

  inspectWorktreeDiff(worktreePath: string): WorktreeDiffReport {
    return (
      demoDiffs[worktreePath] ?? {
        worktree_path: worktreePath,
        branch: "main",
        base_ref: "HEAD",
        total_files: 0,
        total_additions: 0,
        total_deletions: 0,
        truncated_total: false,
        files: [],
        secret_scan: { repo_path: worktreePath, scanned_files: 0, findings: [], passed: true },
      }
    );
  },

  compareWorktreeFile(wtA: string, wtB: string, relPath: string): WorktreeFileCompareReport {
    const da = this.inspectWorktreeDiff(wtA);
    const db = this.inspectWorktreeDiff(wtB);
    const fa = da.files.find((f) => f.path === relPath);
    const fb = db.files.find((f) => f.path === relPath);
    return {
      rel_path: relPath,
      worktree_a: wtA,
      branch_a: da.branch,
      patch_a: fa?.patch ?? "",
      worktree_b: wtB,
      branch_b: db.branch,
      patch_b: fb?.patch ?? "",
      cross_diff: `--- ${da.branch}/${relPath}\n+++ ${db.branch}/${relPath}\n@@ -15,8 +15,12 @@\n-  if (!params.codeVerifier) throw new AuthError("PKCE code_verifier is required");\n-  const res = await fetch(params.tokenEndpoint, { method: "POST", body });\n-  return parseTokenPayload(res);\n+  return withBackoff(3, async () => {\n+    const res = await fetch(params.tokenEndpoint, { method: "POST", body });\n+    return parseTokenPayload(res);\n+  });`,
    };
  },

  dispatchAgentWorktree(opts: WorktreeDispatchOptions): WorktreeDispatchResult {
    const slug = (opts.branch?.trim() || `agent/${opts.task.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "task"}`);
    const dirName = slug.replace(/\//g, "-");
    const wtPath = `${opts.repo_path}/.worktrees/${dirName}`;
    const port = opts.allocate_port ? 3003 + Math.floor(Math.random() * 50) : null;
    const repo = state.snapshot.worktrees.repos.find((r) => r.main_worktree_path === opts.repo_path);
    if (repo) {
      repo.worktrees.push({
        path: wtPath,
        name: dirName,
        branch: slug,
        head_short: "a18c4d2",
        base_branch: "main",
        ahead_count: 0,
        behind_count: 0,
        is_main: false,
        is_detached: false,
        is_locked: false,
        is_prunable: false,
        is_merged: false,
        is_stale_clean: false,
        dirty_files: [],
        dirty_count: 0,
        colliding_files: [],
        missing_env_files: [],
        bloat_bytes: 0,
        last_commit_at: nowIso(),
        active_sessions: opts.agent !== "none" ? [{ id: `${opts.agent}-new`, agent_id: opts.agent, agent_name: opts.agent.toUpperCase(), state: "working", pid: 61200, last_tool: null, session_cost_usd: 0 }] : [],
        active_ports: port ? [{ port, framework: "Dev", pid: 61210, memory_bytes: 64_000_000 }] : [],
        safe_to_prune: true,
        prune_block_reason: null,
      });
      state.snapshot.worktrees.total_worktrees += 1;
    }
    return {
      ok: true,
      worktree: {
        ok: true,
        repo_path: opts.repo_path,
        worktree_path: wtPath,
        branch: slug,
        base_ref: opts.base_ref || "main",
        copied_env_files: opts.copy_env ? [".env"] : [],
        linked_dep_dirs: [],
        allocated_port: port,
        launched_terminal: opts.launch_terminal ? "Ghostty" : null,
        message: `已创建隔离工作区 ${slug}`,
      },
      agent: opts.agent,
      sandbox_profile: opts.sandbox_profile ?? null,
      launch_command: `${opts.agent} --prompt ${JSON.stringify(opts.task)}`,
      checkpoint_id: opts.create_checkpoint ? "ckpt-init-01" : null,
      task_file: `${wtPath}/.cage-task.md`,
      terminal_launched: opts.launch_terminal,
      terminal_name: opts.launch_terminal ? "Ghostty" : null,
      message: `已派发到 ${slug} 并启动 ${opts.agent}`,
    };
  },

  previewLandWorktree(worktreePath: string, strategy: string): WorktreeLandPreview {
    const wt = state.snapshot.worktrees.repos.flatMap((r) => r.worktrees).find((w) => w.path === worktreePath);
    const repo = state.snapshot.worktrees.repos.find((r) => r.worktrees.some((w) => w.path === worktreePath));
    return {
      worktree_path: worktreePath,
      main_worktree_path: repo?.main_worktree_path ?? `${DEMO_REPOS_ROOT}/acme-api`,
      source_branch: wt?.branch ?? "agent/task",
      target_branch: wt?.base_branch || "main",
      strategy,
      commits_ahead: wt?.ahead_count ?? 1,
      commits_behind: wt?.behind_count ?? 0,
      dirty_count: wt?.dirty_count ?? 0,
      target_worktree_clean: true,
      has_conflicts: false,
      conflicting_files: [],
      secret_findings: [],
      commits:
        (wt?.ahead_count ?? 1) > 0
          ? [
              { short_sha: "f42e901", subject: "feat: enforce PKCE code_verifier in exchangeCode", relative_time: "4 分钟前", author: "Claude Code" },
              { short_sha: "8b1c304", subject: "feat: add S256 verifier/challenge generator", relative_time: "11 分钟前", author: "Claude Code" },
              { short_sha: "39a2f1e", subject: "test: cover OAuth PKCE exchange flow", relative_time: "16 分钟前", author: "Claude Code" },
            ].slice(0, wt?.ahead_count ?? 1)
          : [],
      can_land: true,
      block_reasons: [],
      suggested_commit_message: `feat: ${(wt?.branch ?? "task").replace(/^[^/]+\//, "").replace(/-/g, " ")}`,
    };
  },

  landWorktree(opts: WorktreeLandOptions): WorktreeLandResult {
    for (const r of state.snapshot.worktrees.repos) {
      if (opts.cleanup_worktree) {
        const prev = r.worktrees.length;
        r.worktrees = r.worktrees.filter((w) => w.path !== opts.worktree_path);
        if (r.worktrees.length !== prev) {
          state.snapshot.worktrees.total_worktrees = Math.max(0, state.snapshot.worktrees.total_worktrees - 1);
          r.collisions = r.collisions.filter((c) => !c.worktree_paths.includes(opts.worktree_path));
          state.snapshot.worktrees.collisions = state.snapshot.worktrees.collisions.filter(
            (c) => !c.worktree_paths.includes(opts.worktree_path)
          );
          state.snapshot.worktrees.collision_count = state.snapshot.worktrees.collisions.length;
          for (const w of r.worktrees) {
            w.colliding_files = [];
          }
        }
      }
    }
    return {
      ok: true,
      worktree_path: opts.worktree_path,
      main_worktree_path: `${DEMO_REPOS_ROOT}/acme-api`,
      source_branch: "agent/oauth-pkce",
      target_branch: opts.target_branch || "main",
      strategy: opts.strategy,
      landed_commit_sha: "c91a4f8",
      pre_land_checkpoint_id: "ckpt-preland-01",
      cleaned_up: opts.cleanup_worktree,
      branch_deleted: opts.delete_branch,
      conflicting_files: [],
      secret_findings: [],
      message: `已合入 main (c91a4f8)`,
    };
  },

  syncWorktreeFromBase(worktreePath: string, mode = "merge") {
    const wt = state.snapshot.worktrees.repos.flatMap((r) => r.worktrees).find((w) => w.path === worktreePath);
    const synced = wt?.behind_count ?? 0;
    if (wt) wt.behind_count = 0;
    return {
      ok: true,
      worktree_path: worktreePath,
      branch: wt?.branch ?? "branch",
      base_branch: wt?.base_branch || "main",
      mode,
      synced_commits: synced,
      pre_sync_checkpoint_id: synced > 0 ? "ckpt-presync-01" : null,
      conflicting_files: [],
      message: synced > 0 ? `已从 main 同步 ${synced} 个新提交` : "已是最新",
    };
  },

  launchHandoffForWorktree(opts: HandoffLaunchOptions): HandoffLaunchResult {
    const md = `# Cross-Agent Handoff · ${opts.target_agent}\n\n- Worktree: ${opts.worktree_path}\n- Goal: Continue implementing PKCE validation & unit tests\n${opts.extra_note ? `- Operator note: ${opts.extra_note}\n` : ""}`;
    return {
      ok: true,
      worktree_path: opts.worktree_path,
      target_agent: opts.target_agent,
      source_session_id: "claude-91a4b2",
      handoff_file: `${opts.worktree_path}/.cage-handoff.md`,
      prompt_markdown: md,
      launch_command: `${opts.target_agent} "Read .cage-handoff.md and continue"`,
      terminal_launched: opts.launch_terminal,
      terminal_name: opts.launch_terminal ? "Ghostty" : null,
      message: opts.launch_terminal
        ? `已生成交接上下文并在 Ghostty 启动 ${opts.target_agent}`
        : `已生成交接上下文`,
    };
  },

  replaySession(sessionRef: string): SessionReplayReport {
    return {
      session_id: sessionRef,
      agent_id: "claude",
      agent_name: "Claude Code",
      project: "agent-oauth-pkce",
      cwd: `${DEMO_REPOS_ROOT}/acme-api/.worktrees/agent-oauth-pkce`,
      model: "claude-sonnet-4-6",
      total_turns: 3,
      total_cost_usd: 0.42,
      redacted: true,
      turns: [
        { index: 1, role: "user", timestamp: minusMinsIso(15), text: "为 OAuth2 流程补齐 PKCE S256 校验并增加单测。", tools: [], model: null },
        { index: 2, role: "assistant", timestamp: minusMinsIso(12), text: "已新增 src/auth/pkce.ts 并在 exchangeCode 中强制校验 code_verifier。", tools: ["Read", "Edit"], model: "claude-sonnet-4-6" },
        { index: 3, role: "assistant", timestamp: minusMinsIso(4), text: "正在完善 tests/oauth.test.ts 边界用例。", tools: ["Edit", "Bash"], model: "claude-sonnet-4-6" },
      ],
    };
  },

  listCheckpoints(repoPath: string): CheckpointItem[] {
    return structuredClone(demoCheckpoints[repoPath] ?? []);
  },

  createCheckpoint(repoPath: string, label?: string | null): CheckpointItem {
    const item: CheckpointItem = {
      id: `ckpt-${Date.now().toString().slice(-6)}`,
      ref_name: "refs/cage/checkpoints/manual",
      commit_sha: "b82d1f0",
      tree_sha: "40a9c31",
      label: label?.trim() || "手动快照",
      agent: "manual",
      branch: "agent/oauth-pkce",
      head_sha: "f42e901",
      changed_files: 3,
      created_at: nowIso(),
    };
    demoCheckpoints[repoPath] = [item, ...(demoCheckpoints[repoPath] ?? [])];
    return item;
  },

  diffCheckpoint(repoPath: string, id: string): CheckpointDiffResult {
    return {
      repo_path: repoPath,
      checkpoint_id: id,
      label: "PKCE 核心完成前",
      changed_files: ["src/auth/oauth.ts", "tests/oauth.test.ts"],
      additions: 14,
      deletions: 3,
      truncated: false,
      patch: `--- a/src/auth/oauth.ts\n+++ b/src/auth/oauth.ts\n@@ -16,4 +16,9 @@\n+  if (!params.codeVerifier) {\n+    throw new AuthError("PKCE code_verifier is required");\n+  }`,
    };
  },

  resolveApproval(requestId: string): boolean {
    const prev = state.pending_approvals.length;
    state.pending_approvals = state.pending_approvals.filter((p) => p.request_id !== requestId);
    return state.pending_approvals.length !== prev;
  },

  toggleHook(agentId: string, install: boolean) {
    const h = state.snapshot.agent_hooks.find((x) => x.agent_id === agentId);
    if (h) {
      h.installed = install;
      h.detail = install ? "已接入" : "未启用";
    }
    return {
      installed: install,
      config_path: h?.config_path ?? "",
      backup_path: null,
      message: `${h?.agent_name ?? agentId} ${install ? "已启用" : "已关闭"}`,
    };
  },

  saveConfig(cfg: WorkbenchBundle["snapshot"]["config"]) {
    state.snapshot.config = structuredClone(cfg);
    return structuredClone(cfg);
  },
};
