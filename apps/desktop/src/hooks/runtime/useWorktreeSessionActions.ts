import { useCallback, useRef } from "react";
import { invoke } from "@tauri-apps/api/core";
import { loadDemoData } from "../../demoLoader";
import { IS_DEMO, IS_TAURI, downloadTextFile } from "../../lib/demoDlp";
import type {
  SandboxProfile,
  SessionExportResult,
  SessionReplayReport,
  SessionSearchReport,
  WorktreeCommitResult,
  WorktreeCreateResult,
  WorktreeDiffReport,
  WorktreeDiscardResult,
  WorktreePruneResult,
  WorktreeRadarReport,
} from "../../types";
import type { RuntimeActionsDeps } from "../useRuntimeActions";

export function useWorktreeSessionActions(deps: RuntimeActionsDeps) {
  const {
    worktreeRadar,
    setWorktreeRadar,
    setLoadingWorktrees,
    setSessionSearch,
    setSearchingSessions,
    setActiveReplay,
    setActiveReplayRef,
    setLoadingReplay,
    setView,
    setRuntimeSubTab,
    showToast,
  } = deps;

  const demoDiscardedDiffFilesRef = useRef<Record<string, Set<string>>>({});
  const worktreeSeqRef = useRef(0);
  const sessionSearchSeqRef = useRef(0);
  const replaySeqRef = useRef(0);
  const inFlightOpsRef = useRef<Set<string>>(new Set());

  const handleRefreshWorktrees = useCallback(
    async (includeBloat: boolean) => {
      const seq = ++worktreeSeqRef.current;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        if (worktreeSeqRef.current !== seq) return;
        setWorktreeRadar(mod.DEMO_WORKTREE_RADAR);
        showToast(includeBloat ? "Worktree 缓存诊断已完成" : "Worktree 冲突雷达已刷新");
        return;
      }
      if (!IS_TAURI) return;
      setLoadingWorktrees(true);
      try {
        const rep = await invoke<WorktreeRadarReport>("scan_worktrees_radar_cmd", { includeBloat });
        if (worktreeSeqRef.current !== seq) return;
        setWorktreeRadar(rep);
        showToast(
          rep.collision_count > 0
            ? `扫描完成 · 发现 ${rep.collision_count} 处文件冲突`
            : `扫描完成 · ${rep.total_worktrees} 个 Worktree 无冲突`
        );
      } catch (e) {
        if (worktreeSeqRef.current === seq) {
          showToast(`Worktree 扫描失败：${String(e)}`, "err");
        }
      } finally {
        if (worktreeSeqRef.current === seq) {
          setLoadingWorktrees(false);
        }
      }
    },
    [showToast]
  );

  const handlePruneWorktree = useCallback(
    async (worktreePath: string, dryRun: boolean): Promise<boolean> => {
      if (IS_DEMO) {
        if (dryRun) {
          showToast(`演练：可安全移除 ${worktreePath}`, "info");
          return false;
        }
        setWorktreeRadar((prev) =>
          prev
            ? {
                ...prev,
                total_worktrees: Math.max(0, prev.total_worktrees - 1),
                prunable_count: Math.max(0, prev.prunable_count - 1),
                repos: prev.repos.map((r) => ({
                  ...r,
                  worktrees: r.worktrees.filter((w) => w.path !== worktreePath),
                })),
              }
            : prev
        );
        showToast(`已移除已合并的 Worktree · ${worktreePath.split("/").pop() ?? worktreePath}`);
        return true;
      }
      if (!IS_TAURI) return false;
      const opKey = `prune:${worktreePath}`;
      if (inFlightOpsRef.current.has(opKey)) return false;
      inFlightOpsRef.current.add(opKey);
      try {
        const res = await invoke<WorktreePruneResult>("prune_worktree_cmd", {
          worktreePath,
          force: false,
          dryRun,
        });
        showToast(res.message, dryRun ? "info" : "ok");
        if (!dryRun && res.ok) {
          await handleRefreshWorktrees(false);
          return true;
        }
        return false;
      } catch (e) {
        showToast(`清理 Worktree 失败：${String(e)}`, "err");
        return false;
      } finally {
        inFlightOpsRef.current.delete(opKey);
      }
    },
    [handleRefreshWorktrees, showToast]
  );

  const handleInspectWorktreeDiff = useCallback(
    async (worktreePath: string, baseRef?: string): Promise<WorktreeDiffReport | null> => {
      if (IS_DEMO) {
        const mod = await loadDemoData();
        const demoDiff = mod.DEMO_WORKTREE_DIFF;
        const wt = worktreeRadar?.repos
          .flatMap((r) => r.worktrees)
          .find((w) => w.path === worktreePath);
        const discarded = demoDiscardedDiffFilesRef.current[worktreePath];
        const remainingFiles = discarded
          ? demoDiff.files.filter((f) => !discarded.has(f.path))
          : demoDiff.files;
        const remainingPaths = new Set(remainingFiles.map((f) => f.path));
        return {
          ...demoDiff,
          worktree_path: worktreePath,
          branch: wt?.branch || demoDiff.branch,
          total_files: remainingFiles.length,
          total_additions: remainingFiles.reduce((acc, f) => acc + f.additions, 0),
          total_deletions: remainingFiles.reduce((acc, f) => acc + f.deletions, 0),
          files: remainingFiles,
          secret_scan: {
            ...demoDiff.secret_scan,
            repo_path: worktreePath,
            scanned_files: remainingFiles.length,
            findings: demoDiff.secret_scan.findings.filter((item) =>
              remainingPaths.has(item.file)
            ),
          },
          diff_impact: remainingFiles.length > 0 ? demoDiff.diff_impact : null,
        };
      }
      if (!IS_TAURI) return null;
      try {
        return await invoke<WorktreeDiffReport>("inspect_worktree_diff_cmd", {
          worktreePath,
          baseRef: baseRef ?? null,
          includeUntracked: true,
        });
      } catch (e) {
        showToast(`读取变更失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast, worktreeRadar]
  );

  const handleCommitWorktree = useCallback(
    async (
      worktreePath: string,
      message: string,
      stageAll: boolean
    ): Promise<WorktreeCommitResult | null> => {
      if (IS_DEMO) {
        const mod = await loadDemoData();
        const wt = worktreeRadar?.repos
          .flatMap((r) => r.worktrees)
          .find((w) => w.path === worktreePath);
        const branch = wt?.branch || "feat/oauth";
        showToast(`已提交 ${branch}`);
        return {
          ok: true,
          worktree_path: worktreePath,
          branch,
          commit_sha: "demo9a2f",
          gate_report: mod.DEMO_PRE_COMMIT_GATE,
          message: `已提交 ${branch}`,
        };
      }
      if (!IS_TAURI) return null;
      const opKey = `commit:${worktreePath}`;
      if (inFlightOpsRef.current.has(opKey)) return null;
      inFlightOpsRef.current.add(opKey);
      try {
        const res = await invoke<WorktreeCommitResult>("commit_worktree_cmd", {
          worktreePath,
          message,
          stageAll,
          bypassGate: false,
        });
        if (res.ok) {
          showToast(`已提交 ${res.branch}`);
          await handleRefreshWorktrees(false);
        } else {
          showToast(res.message, "err");
        }
        return res;
      } catch (e) {
        showToast(`提交变更失败：${String(e)}`, "err");
        return null;
      } finally {
        inFlightOpsRef.current.delete(opKey);
      }
    },
    [handleRefreshWorktrees, showToast, worktreeRadar]
  );

  const handleDiscardWorktreeChanges = useCallback(
    async (worktreePath: string, files: string[]): Promise<WorktreeDiscardResult | null> => {
      if (IS_DEMO) {
        const mod = await loadDemoData();
        const existingSet = new Set(demoDiscardedDiffFilesRef.current[worktreePath] ?? []);
        const targetFiles =
          files.length > 0
            ? files.filter((f) => !existingSet.has(f))
            : mod.DEMO_WORKTREE_DIFF.files
                .map((f) => f.path)
                .filter((p) => !existingSet.has(p));
        targetFiles.forEach((f) => existingSet.add(f));
        demoDiscardedDiffFilesRef.current[worktreePath] = existingSet;
        const count = targetFiles.length;
        showToast(`已丢弃 ${count} 个文件变更`);
        return {
          ok: true,
          worktree_path: worktreePath,
          dry_run: false,
          discarded_files: targetFiles,
          message: `已丢弃 ${count} 个文件变更`,
        };
      }
      if (!IS_TAURI) return null;
      const opKey = `discard:${worktreePath}`;
      if (inFlightOpsRef.current.has(opKey)) return null;
      inFlightOpsRef.current.add(opKey);
      try {
        const res = await invoke<WorktreeDiscardResult>("discard_worktree_changes_cmd", {
          worktreePath,
          files,
          dryRun: false,
        });
        showToast(`已丢弃 ${res.discarded_files.length} 个文件变更`);
        await handleRefreshWorktrees(false);
        return res;
      } catch (e) {
        showToast(`丢弃变更失败：${String(e)}`, "err");
        return null;
      } finally {
        inFlightOpsRef.current.delete(opKey);
      }
    },
    [handleRefreshWorktrees, showToast]
  );

  const handleCreateWorktree = useCallback(
    async (opts: {
      repoPath: string;
      branch: string;
      baseRef?: string;
      copyEnv: boolean;
      allocatePort: boolean;
      agent?: string;
      profile?: SandboxProfile;
      terminal?: string;
    }): Promise<WorktreeCreateResult | null> => {
      const branch = opts.branch.trim();
      if (IS_DEMO) {
        const isValidBranch =
          branch.length > 0 &&
          branch.length <= 120 &&
          /^[A-Za-z0-9][A-Za-z0-9._/-]*$/.test(branch) &&
          !branch.includes("..") &&
          !branch.includes("//") &&
          !branch.includes("@{") &&
          !branch.endsWith(".lock") &&
          !branch.endsWith("/") &&
          !branch.endsWith(".");
        if (!isValidBranch) {
          showToast("分支名称格式无效", "err");
          return null;
        }
        const mod = await loadDemoData();
        showToast(`已创建工作区 ${branch}`);
        return {
          ok: true,
          repo_path: opts.repoPath,
          worktree_path: `${opts.repoPath}/.worktrees/${branch.replace(/\//g, "-")}`,
          branch,
          copied_env_files: opts.copyEnv ? [".env"] : [],
          linked_deps: [],
          allocated_port: opts.allocatePort ? 3001 : null,
          repo_trust: mod.DEMO_REPO_TRUST,
          launched_terminal: opts.agent ? "Ghostty" : null,
          message: `已创建工作区 ${branch}`,
        };
      }
      if (!IS_TAURI) return null;
      const opKey = `create:${opts.repoPath}:${branch}`;
      if (inFlightOpsRef.current.has(opKey)) return null;
      inFlightOpsRef.current.add(opKey);
      try {
        const res = await invoke<WorktreeCreateResult>("create_agent_worktree_cmd", {
          repoPath: opts.repoPath,
          branch,
          baseRef: opts.baseRef ?? null,
          copyEnv: opts.copyEnv,
          allocatePort: opts.allocatePort,
          agent: opts.agent ?? null,
          profile: opts.profile ?? null,
          terminal: opts.terminal ?? null,
        });
        if (res.ok) {
          showToast(`已创建工作区 ${res.branch}`);
          await handleRefreshWorktrees(false);
        } else {
          showToast(res.message || "创建工作区失败", "err");
        }
        return res;
      } catch (e) {
        showToast(`创建工作区失败：${String(e)}`, "err");
        return null;
      } finally {
        inFlightOpsRef.current.delete(opKey);
      }
    },
    [handleRefreshWorktrees, showToast]
  );

  const handleSearchSessions = useCallback(
    async (query: string, agent?: string, days?: number) => {
      const seq = ++sessionSearchSeqRef.current;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        if (sessionSearchSeqRef.current !== seq) return;
        const q = query.trim().toLowerCase();
        const filtered = mod.DEMO_SESSION_SEARCH.hits.filter((h) => {
          if (agent && h.agent_id !== agent) return false;
          if (!q) return true;
          return (
            h.project.toLowerCase().includes(q) ||
            h.snippet.toLowerCase().includes(q) ||
            h.agent_name.toLowerCase().includes(q)
          );
        });
        setSessionSearch({
          ...mod.DEMO_SESSION_SEARCH,
          query,
          total_hits: filtered.length,
          hits: filtered,
        });
        return;
      }
      if (!IS_TAURI) return;
      if (!query.trim()) {
        setSessionSearch(null);
        setSearchingSessions(false);
        return;
      }
      setSearchingSessions(true);
      try {
        const rep = await invoke<SessionSearchReport>("search_session_transcripts_cmd", {
          query,
          agent: agent ?? null,
          project: null,
          days: days ?? null,
          limit: 40,
        });
        if (sessionSearchSeqRef.current !== seq) return;
        setSessionSearch(rep);
      } catch (e) {
        if (sessionSearchSeqRef.current === seq) {
          showToast(`检索历史会话失败：${String(e)}`, "err");
        }
      } finally {
        if (sessionSearchSeqRef.current === seq) {
          setSearchingSessions(false);
        }
      }
    },
    [showToast]
  );

  const handleReplaySession = useCallback(
    async (sessionRef: string, redact = true, anonymizePaths = false) => {
      if (!sessionRef) return;
      const seq = ++replaySeqRef.current;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        if (replaySeqRef.current !== seq) return;
        setActiveReplayRef(sessionRef);
        setActiveReplay({
          ...mod.DEMO_SESSION_REPLAY,
          session_id: sessionRef.includes("/") ? mod.DEMO_SESSION_REPLAY.session_id : sessionRef,
          redacted: redact,
        });
        return;
      }
      if (!IS_TAURI) return;
      setLoadingReplay(true);
      try {
        const rep = await invoke<SessionReplayReport>("replay_session_transcript_cmd", {
          sessionRef,
          redact,
          anonymizePaths,
          limit: 150,
        });
        if (replaySeqRef.current !== seq) return;
        setActiveReplayRef(rep.agent_id === "opencode" ? rep.session_id : sessionRef);
        setActiveReplay(rep);
      } catch (e) {
        if (replaySeqRef.current === seq) {
          showToast(`加载会话回放失败：${String(e)}`, "err");
        }
      } finally {
        if (replaySeqRef.current === seq) {
          setLoadingReplay(false);
        }
      }
    },
    [showToast]
  );

  const handleExportSession = useCallback(
    async (
      sessionRef: string,
      format: "markdown" | "html",
      redact: boolean,
      anonymizePaths: boolean
    ) => {
      const ext = format === "html" ? "html" : "md";
      const mime = format === "html" ? "text/html;charset=utf-8" : "text/markdown;charset=utf-8";
      const stamp = new Date().toISOString().slice(0, 10);
      const filename = `cage-session-${stamp}.${ext}`;
      if (IS_DEMO || !IS_TAURI) {
        const content =
          format === "html"
            ? `<!doctype html><html><head><meta charset="utf-8"><title>Cage 会话导出</title></head><body><h1>会话回放导出</h1><p>脱敏：${redact ? "是" : "否"}</p></body></html>`
            : `# Cage 会话回放导出\n\n- 脱敏：${redact ? "是" : "否"}\n- 路径匿名：${anonymizePaths ? "是" : "否"}\n`;
        downloadTextFile(filename, content, mime);
        showToast(`已导出 ${filename}`);
        return;
      }
      try {
        const res = await invoke<SessionExportResult>("export_session_transcript_cmd", {
          sessionRef,
          format,
          redact,
          anonymizePaths,
          outPath: null,
        });
        showToast(`已导出至 ${res.written_path ?? filename}`);
      } catch (e) {
        showToast(`导出会话失败：${String(e)}`, "err");
      }
    },
    [showToast]
  );

  const handleCloseReplay = useCallback(() => {
    replaySeqRef.current += 1;
    setLoadingReplay(false);
    setActiveReplay(null);
    setActiveReplayRef(null);
  }, [setActiveReplay, setActiveReplayRef, setLoadingReplay]);

  const handleJumpToSessionReplay = useCallback(
    (sessionId: string) => {
      setRuntimeSubTab("sessions");
      setView("runtime");
      handleReplaySession(sessionId, true, false);
    },
    [handleReplaySession]
  );

  return {
    handleRefreshWorktrees,
    handlePruneWorktree,
    handleInspectWorktreeDiff,
    handleCommitWorktree,
    handleDiscardWorktreeChanges,
    handleCreateWorktree,
    handleSearchSessions,
    handleReplaySession,
    handleCloseReplay,
    handleExportSession,
    handleJumpToSessionReplay,
  };
}
