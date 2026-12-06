import { useCallback, useRef } from "react";
import { invoke } from "@tauri-apps/api/core";
import { loadDemoData } from "../../demoLoader";
import { IS_DEMO, IS_TAURI } from "../../lib/demoDlp";
import type {
  CheckpointCreateResult,
  CheckpointDiffResult,
  CheckpointItem,
  CheckpointPruneResult,
  CheckpointRestoreResult,
} from "../../types";
import type { RuntimeActionsDeps } from "../useRuntimeActions";

export function useCheckpointActions(deps: RuntimeActionsDeps) {
  const {
    status,
    liveSessions,
    setView,
    setRuntimeSubTab,
    showToast,
  } = deps;

  const demoCheckpointsRef = useRef<CheckpointItem[] | null>(null);
  const inFlightOpsRef = useRef<Set<string>>(new Set());

  const handleListCheckpoints = useCallback(
    async (repoPath: string): Promise<CheckpointItem[]> => {
      if (!repoPath) return [];
      if (IS_DEMO) {
        if (!demoCheckpointsRef.current) {
          const mod = await loadDemoData();
          demoCheckpointsRef.current = [...mod.DEMO_CHECKPOINTS];
        }
        return demoCheckpointsRef.current;
      }
      if (!IS_TAURI) return [];
      try {
        return await invoke<CheckpointItem[]>("list_checkpoints_cmd", { repoPath });
      } catch (e) {
        showToast(`读取影子快照失败：${String(e)}`, "err");
        return [];
      }
    },
    [showToast]
  );

  const handleCreateCheckpoint = useCallback(
    async (repoPath: string, label?: string): Promise<CheckpointItem | null> => {
      if (!repoPath) return null;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        if (!demoCheckpointsRef.current) {
          demoCheckpointsRef.current = [...mod.DEMO_CHECKPOINTS];
        }
        const item: CheckpointItem = {
          id: `demo-${Date.now().toString(36)}`,
          ref_name: `refs/cage/checkpoints/demo-${Date.now().toString(36)}`,
          commit_sha: "demo1234567890abcdef1234567890abcdef1234",
          tree_sha: "abcd1234567890abcdef1234567890abcdef1234",
          label: label || "手动快照",
          agent: "manual",
          branch: "main",
          head_sha: "43665ac",
          changed_files: 2,
          created_at: new Date().toISOString(),
        };
        demoCheckpointsRef.current = [item, ...demoCheckpointsRef.current];
        showToast(`已创建影子快照 · ${item.label}`);
        return item;
      }
      if (!IS_TAURI) return null;
      const opKey = `ckpt-create:${repoPath}`;
      if (inFlightOpsRef.current.has(opKey)) return null;
      inFlightOpsRef.current.add(opKey);
      try {
        const res = await invoke<CheckpointCreateResult>("create_checkpoint_cmd", {
          repoPath,
          label: label ?? null,
          agent: "desktop",
        });
        showToast(res.message);
        return res.checkpoint;
      } catch (e) {
        showToast(`创建影子快照失败：${String(e)}`, "err");
        return null;
      } finally {
        inFlightOpsRef.current.delete(opKey);
      }
    },
    [showToast]
  );

  const handleDiffCheckpoint = useCallback(
    async (repoPath: string, checkpointId: string): Promise<CheckpointDiffResult | null> => {
      if (!repoPath || !checkpointId) return null;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        return { ...mod.DEMO_CHECKPOINT_DIFF, repo_path: repoPath, checkpoint_id: checkpointId };
      }
      if (!IS_TAURI) return null;
      try {
        return await invoke<CheckpointDiffResult>("diff_checkpoint_cmd", {
          repoPath,
          checkpointId,
        });
      } catch (e) {
        showToast(`比对快照失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast]
  );

  const handleRestoreCheckpoint = useCallback(
    async (
      repoPath: string,
      checkpointId: string,
      files: string[],
      dryRun: boolean
    ): Promise<CheckpointRestoreResult | null> => {
      if (!repoPath || !checkpointId) return null;
      if (IS_DEMO) {
        const res: CheckpointRestoreResult = {
          ok: true,
          dry_run: dryRun,
          repo_path: repoPath,
          checkpoint_id: checkpointId,
          safety_checkpoint_id: "pre-restore-demo",
          restored_files: files.length > 0 ? files : ["crates/crawler/src/scheduler.rs"],
          removed_files: [],
          message: "已回滚并自动保存恢复前快照",
        };
        showToast(res.message);
        return res;
      }
      if (!IS_TAURI) return null;
      const opKey = dryRun ? null : `restore-ckpt:${repoPath}`;
      if (opKey && inFlightOpsRef.current.has(opKey)) return null;
      if (opKey) inFlightOpsRef.current.add(opKey);
      try {
        const res = await invoke<CheckpointRestoreResult>("restore_checkpoint_cmd", {
          repoPath,
          checkpointId,
          files,
          dryRun,
        });
        showToast(res.message);
        return res;
      } catch (e) {
        showToast(`回滚快照失败：${String(e)}`, "err");
        return null;
      } finally {
        if (opKey) inFlightOpsRef.current.delete(opKey);
      }
    },
    [showToast]
  );

  const handlePruneCheckpoints = useCallback(
    async (repoPath: string, keep: number): Promise<CheckpointPruneResult | null> => {
      if (!repoPath) return null;
      if (IS_DEMO) {
        const list = demoCheckpointsRef.current ?? [];
        const removed = list.slice(keep).map((x) => x.id);
        demoCheckpointsRef.current = list.slice(0, keep);
        const res: CheckpointPruneResult = {
          ok: true,
          dry_run: false,
          repo_path: repoPath,
          kept_count: demoCheckpointsRef.current.length,
          removed_ids: removed,
          message: `已清理 ${removed.length} 个旧快照`,
        };
        showToast(res.message);
        return res;
      }
      if (!IS_TAURI) return null;
      const opKey = `prune-checkpoints:${repoPath}`;
      if (inFlightOpsRef.current.has(opKey)) return null;
      inFlightOpsRef.current.add(opKey);
      try {
        const res = await invoke<CheckpointPruneResult>("prune_checkpoints_cmd", {
          repoPath,
          keep,
          dryRun: false,
        });
        showToast(res.message);
        return res;
      } catch (e) {
        showToast(`清理快照失败：${String(e)}`, "err");
        return null;
      } finally {
        inFlightOpsRef.current.delete(opKey);
      }
    },
    [showToast]
  );

  const handleQuickSnapshot = useCallback(async () => {
    const repo =
      liveSessions?.sessions.find((s) => s.project_path && s.project_path !== "unknown")
        ?.project_path ??
      status?.memory_overview.projects.find((p) => !p.is_global && p.path)?.path ??
      "";
    if (!repo) {
      setRuntimeSubTab("checkpoints");
      setView("runtime");
      return;
    }
    await handleCreateCheckpoint(repo, "循环告警自动快照");
  }, [handleCreateCheckpoint, liveSessions?.sessions, status?.memory_overview.projects]);

  return {
    handleListCheckpoints,
    handleCreateCheckpoint,
    handleDiffCheckpoint,
    handleRestoreCheckpoint,
    handlePruneCheckpoints,
    handleQuickSnapshot,
  };
}
