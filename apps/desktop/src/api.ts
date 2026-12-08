import { invoke } from "@tauri-apps/api/core";
import { demoBackend } from "./demoData";
import type {
  AppUpdateInfo,
  AppUpdateInstallResult,
  CageConfig,
  CheckpointCreateResult,
  CheckpointDiffResult,
  CheckpointItem,
  CheckpointRestoreResult,
  HandoffLaunchOptions,
  HandoffLaunchResult,
  HookInstallResult,
  KillResult,
  SessionReplayReport,
  TerminalLaunchResult,
  TrayPopoverState,
  WorkbenchBundle,
  WorktreeCommitResult,
  WorktreeDiffReport,
  WorktreeDiscardResult,
  WorktreeDispatchOptions,
  WorktreeDispatchResult,
  WorktreeFileCompareReport,
  WorktreeLandOptions,
  WorktreeLandPreview,
  WorktreeLandResult,
  WorktreePruneResult,
  WorktreeSyncResult,
} from "./types";

export function isTauriRuntime(): boolean {
  return (
    typeof window !== "undefined" &&
    ("__TAURI_INTERNALS__" in window || "__TAURI__" in window)
  );
}

export function isDemoMode(): boolean {
  if (typeof window === "undefined") return false;
  if (new URLSearchParams(window.location.search).get("demo") === "1") return true;
  return !isTauriRuntime();
}

export const api = {
  async getWorkbenchBundle(forceRefresh = false): Promise<WorkbenchBundle> {
    if (isDemoMode()) return demoBackend.getWorkbenchBundle();
    return invoke<WorkbenchBundle>("get_workbench_bundle", { forceRefresh });
  },

  async getTrayPopoverState(): Promise<TrayPopoverState> {
    if (isDemoMode()) return demoBackend.getTrayPopoverState();
    return invoke<TrayPopoverState>("get_tray_popover_state");
  },

  async dispatchAgentWorktree(opts: WorktreeDispatchOptions): Promise<WorktreeDispatchResult> {
    if (isDemoMode()) return demoBackend.dispatchAgentWorktree(opts);
    return invoke<WorktreeDispatchResult>("dispatch_agent_worktree", { opts });
  },

  async inspectWorktreeDiff(
    worktreePath: string,
    baseRef?: string | null
  ): Promise<WorktreeDiffReport> {
    if (isDemoMode()) return demoBackend.inspectWorktreeDiff(worktreePath);
    return invoke<WorktreeDiffReport>("inspect_worktree_diff", {
      worktreePath,
      baseRef: baseRef ?? null,
      includeUntracked: true,
    });
  },

  async compareWorktreeFile(
    worktreeA: string,
    worktreeB: string,
    relPath: string
  ): Promise<WorktreeFileCompareReport> {
    if (isDemoMode()) return demoBackend.compareWorktreeFile(worktreeA, worktreeB, relPath);
    return invoke<WorktreeFileCompareReport>("compare_worktree_file", {
      worktreeA,
      worktreeB,
      relPath,
    });
  },

  async commitWorktree(
    worktreePath: string,
    message: string,
    stageAll = true,
    bypassGate = false
  ): Promise<WorktreeCommitResult> {
    if (isDemoMode()) {
      return {
        ok: true,
        worktree_path: worktreePath,
        branch: "agent/task",
        commit_sha: "d14a9b2",
        message: `已提交 ${message}`,
      };
    }
    return invoke<WorktreeCommitResult>("commit_worktree", {
      worktreePath,
      message,
      stageAll,
      bypassGate,
    });
  },

  async previewLandWorktree(
    worktreePath: string,
    strategy = "squash",
    targetBranch?: string | null
  ): Promise<WorktreeLandPreview> {
    if (isDemoMode()) return demoBackend.previewLandWorktree(worktreePath, strategy);
    return invoke<WorktreeLandPreview>("preview_land_worktree", {
      worktreePath,
      targetBranch: targetBranch ?? null,
      strategy,
    });
  },

  async landWorktree(opts: WorktreeLandOptions): Promise<WorktreeLandResult> {
    if (isDemoMode()) return demoBackend.landWorktree(opts);
    return invoke<WorktreeLandResult>("land_worktree", { opts });
  },

  async syncWorktreeFromBase(
    worktreePath: string,
    baseBranch?: string | null,
    mode: "merge" | "rebase" = "merge"
  ): Promise<WorktreeSyncResult> {
    if (isDemoMode()) return demoBackend.syncWorktreeFromBase(worktreePath, mode);
    return invoke<WorktreeSyncResult>("sync_worktree_from_base", {
      worktreePath,
      baseBranch: baseBranch ?? null,
      mode,
    });
  },

  async discardWorktreeChanges(
    worktreePath: string,
    files: string[],
    dryRun = false
  ): Promise<WorktreeDiscardResult> {
    if (isDemoMode()) {
      return {
        ok: true,
        worktree_path: worktreePath,
        dry_run: dryRun,
        discarded_files: files,
        safety_checkpoint_id: "ckpt-safe-01",
        message: `已还原 ${files.length || "全部"} 项改动`,
      };
    }
    return invoke<WorktreeDiscardResult>("discard_worktree_changes", {
      worktreePath,
      files,
      dryRun,
    });
  },

  async pruneWorktree(worktreePath: string, force = false): Promise<WorktreePruneResult> {
    if (isDemoMode()) {
      return { ok: true, path: worktreePath, dry_run: false, message: "已移除工作区" };
    }
    return invoke<WorktreePruneResult>("prune_worktree", {
      worktreePath,
      force,
      dryRun: false,
    });
  },

  async listCheckpoints(repoPath: string): Promise<CheckpointItem[]> {
    if (isDemoMode()) return demoBackend.listCheckpoints(repoPath);
    return invoke<CheckpointItem[]>("list_checkpoints", { repoPath });
  },

  async createCheckpoint(
    repoPath: string,
    label?: string | null
  ): Promise<CheckpointCreateResult> {
    if (isDemoMode()) {
      const ckpt = demoBackend.createCheckpoint(repoPath, label);
      return { created: true, deduplicated: false, repo_path: repoPath, checkpoint: ckpt, message: "已保存快照" };
    }
    return invoke<CheckpointCreateResult>("create_checkpoint", {
      repoPath,
      label: label ?? null,
      agent: "manual",
    });
  },

  async diffCheckpoint(repoPath: string, checkpointId: string): Promise<CheckpointDiffResult> {
    if (isDemoMode()) return demoBackend.diffCheckpoint(repoPath, checkpointId);
    return invoke<CheckpointDiffResult>("diff_checkpoint", { repoPath, checkpointId });
  },

  async restoreCheckpoint(
    repoPath: string,
    checkpointId: string,
    files: string[] = []
  ): Promise<CheckpointRestoreResult> {
    if (isDemoMode()) {
      return {
        ok: true,
        dry_run: false,
        repo_path: repoPath,
        checkpoint_id: checkpointId,
        safety_checkpoint_id: "ckpt-before-restore",
        restored_files: files,
        removed_files: [],
        message: `已恢复到快照 ${checkpointId}`,
      };
    }
    return invoke<CheckpointRestoreResult>("restore_checkpoint", {
      repoPath,
      checkpointId,
      files,
      dryRun: false,
    });
  },

  async launchHandoffForWorktree(opts: HandoffLaunchOptions): Promise<HandoffLaunchResult> {
    if (isDemoMode()) return demoBackend.launchHandoffForWorktree(opts);
    return invoke<HandoffLaunchResult>("launch_handoff_for_worktree", { opts });
  },

  async replaySessionTranscript(sessionRef: string): Promise<SessionReplayReport> {
    if (isDemoMode()) return demoBackend.replaySession(sessionRef);
    return invoke<SessionReplayReport>("replay_session_transcript", {
      sessionRef,
      redact: true,
      anonymizePaths: false,
      limit: 120,
    });
  },

  async resumeSessionInTerminal(
    sessionRef: string,
    terminal?: string | null
  ): Promise<TerminalLaunchResult> {
    if (isDemoMode()) return { terminal_name: "Ghostty", message: "已在终端恢复会话" };
    return invoke<TerminalLaunchResult>("resume_session_in_terminal", {
      sessionRef,
      terminal: terminal ?? null,
    });
  },

  async focusLiveSession(agentName: string, projectPath: string): Promise<string> {
    if (isDemoMode()) return `已切换到 ${agentName}`;
    return invoke<string>("focus_live_session", { agentName, projectPath });
  },

  async terminateLiveSession(
    pid: number,
    expectedStartTime?: number | null,
    force = false
  ): Promise<string> {
    if (isDemoMode()) return `已停止进程 ${pid}`;
    return invoke<string>("terminate_live_session", {
      pid,
      force,
      expectedStartTime: expectedStartTime ?? null,
    });
  },

  async resolveApprovalRequest(
    requestId: string,
    allow: boolean,
    reason?: string | null
  ): Promise<boolean> {
    if (isDemoMode()) return demoBackend.resolveApproval(requestId);
    return invoke<boolean>("resolve_approval_request", {
      requestId,
      allow,
      reason: reason ?? null,
    });
  },

  async acknowledgeAttentionEvent(id: string): Promise<boolean> {
    if (isDemoMode()) return true;
    return invoke<boolean>("acknowledge_attention_event", { id });
  },

  async focusAttentionTarget(
    cwd?: string | null,
    agent?: string | null,
    eventId?: string | null
  ): Promise<string> {
    if (isDemoMode()) return "已聚焦目标终端";
    return invoke<string>("focus_attention_target", {
      cwd: cwd ?? null,
      agent: agent ?? null,
      eventId: eventId ?? null,
    });
  },

  async openWorktreeTerminal(worktreePath: string, terminalId?: string | null): Promise<string> {
    if (isDemoMode()) return `已在终端打开 ${worktreePath}`;
    return invoke<string>("open_worktree_terminal", {
      worktreePath,
      terminalId: terminalId ?? null,
    });
  },

  async openFolder(path: string): Promise<string> {
    if (isDemoMode()) return `已打开 ${path}`;
    return invoke<string>("open_folder", { path });
  },

  async openLocalUrl(port: number): Promise<string> {
    if (isDemoMode()) return `已打开 localhost:${port}`;
    return invoke<string>("open_local_url", { port });
  },

  async releasePort(port: number, force = false): Promise<KillResult> {
    if (isDemoMode()) {
      return { port, pid: 0, process_name: "node", killed: true, message: `已释放端口 :${port}` };
    }
    return invoke<KillResult>("release_port", { port, dryRun: false, force });
  },

  async pinRepo(path: string): Promise<CageConfig> {
    if (isDemoMode()) {
      const cfg = demoBackend.getWorkbenchBundle().snapshot.config;
      if (!cfg.pinned_repos.includes(path)) cfg.pinned_repos.push(path);
      return demoBackend.saveConfig(cfg);
    }
    return invoke<CageConfig>("pin_repo", { path });
  },

  async unpinRepo(path: string): Promise<CageConfig> {
    if (isDemoMode()) {
      const cfg = demoBackend.getWorkbenchBundle().snapshot.config;
      cfg.pinned_repos = cfg.pinned_repos.filter((p) => p !== path);
      return demoBackend.saveConfig(cfg);
    }
    return invoke<CageConfig>("unpin_repo", { path });
  },

  async pickDirectoryDialog(): Promise<string | null> {
    if (isDemoMode()) return null;
    return invoke<string | null>("pick_directory_dialog");
  },

  async updateConfig(config: CageConfig): Promise<CageConfig> {
    if (isDemoMode()) return demoBackend.saveConfig(config);
    return invoke<CageConfig>("update_config", { config });
  },

  async toggleAgentHook(agentId: string, install: boolean): Promise<HookInstallResult> {
    if (isDemoMode()) return demoBackend.toggleHook(agentId, install);
    return invoke<HookInstallResult>("toggle_agent_hook", { agentId, install });
  },

  async updateAutostart(enabled: boolean): Promise<string> {
    if (isDemoMode()) return enabled ? "已开启开机自启" : "已关闭开机自启";
    return invoke<string>("update_autostart", { enabled });
  },

  async installCageCli(): Promise<string> {
    if (isDemoMode()) return "已安装 cage 命令";
    return invoke<string>("install_cage_cli_to_path");
  },

  async checkUpdate(): Promise<AppUpdateInfo> {
    if (isDemoMode()) {
      return {
        current_version: "0.8.0",
        latest_version: "0.8.0",
        has_update: false,
        release_url: "https://github.com/JWJW000/cage/releases",
        notes: "",
      };
    }
    return invoke<AppUpdateInfo>("check_app_update");
  },

  async installUpdate(): Promise<AppUpdateInstallResult> {
    if (isDemoMode()) {
      return { ok: true, should_relaunch: false, target_path: "", message: "已是最新版本" };
    }
    return invoke<AppUpdateInstallResult>("install_app_update", { dryRun: false });
  },

  async openMainWindow(action?: string | null): Promise<void> {
    if (isDemoMode()) return;
    await invoke("open_main_window", { action: action ?? null });
  },
};

export function fmtRelativeTime(iso: string | null | undefined): string {
  if (!iso) return "";
  const ms = Date.now() - Date.parse(iso);
  if (!Number.isFinite(ms)) return "";
  const secs = Math.max(0, Math.floor(ms / 1000));
  if (secs < 60) return "刚刚";
  const mins = Math.floor(secs / 60);
  if (mins < 60) return `${mins} 分钟前`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs} 小时前`;
  return `${Math.floor(hrs / 24)} 天前`;
}

export function fmtDuration(secs: number): string {
  if (secs < 60) return `${secs}s`;
  const m = Math.floor(secs / 60);
  if (m < 60) return `${m}m`;
  return `${Math.floor(m / 60)}h ${m % 60}m`;
}

export function fmtShortPath(path: string): string {
  return path.replace(/^\/Users\/[^/]+/, "~");
}
