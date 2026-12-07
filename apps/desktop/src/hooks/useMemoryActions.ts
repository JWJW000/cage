import { useCallback, useRef, type Dispatch, type MutableRefObject, type SetStateAction } from "react";
import { invoke } from "@tauri-apps/api/core";
import { loadDemoData } from "../demoLoader";
import { IS_DEMO, IS_TAURI, isGlobalMemoryPath } from "../lib/demoDlp";
import type { ToastMsg, ViewId } from "../lib/viewRegistry";
import type {
  BatchFixItem,
  CandidateApproveResult,
  CandidateHarvestResult,
  CrossFileSyncCandidate,
  CrossFileSyncItem,
  GitDiffImpactReport,
  GraphReportExportResult,
  ImpactReport,
  MemoryFactAnalysis,
  MemoryGitHookResult,
  MemoryGitHookStatus,
  MemoryLineEditResult,
  MemoryMutationResult,
  MemoryQueryAnswer,
  MemoryRewriteDraft,
  ProjectMemoryDetail,
  RuleSyncPlan,
  StatusSnapshot,
} from "../types";

export interface MemoryActionsDeps {
  status: StatusSnapshot | null;
  selectedProjectPath: string;
  selectedProjectPathRef: MutableRefObject<string>;
  memoryLoadSeqRef: MutableRefObject<number>;
  memoryDetail: ProjectMemoryDetail | null;
  setSelectedProjectPath: Dispatch<SetStateAction<string>>;
  setMemoryDetail: Dispatch<SetStateAction<ProjectMemoryDetail | null>>;
  setDistilling: Dispatch<SetStateAction<boolean>>;
  setGitHookStatus: Dispatch<SetStateAction<MemoryGitHookStatus | null>>;
  setTogglingGitHook: Dispatch<SetStateAction<boolean>>;
  setView: Dispatch<SetStateAction<ViewId>>;
  loadProjectMemory: (projectPath: string, force?: boolean) => Promise<void>;
  refresh: (silent?: boolean, force?: boolean) => Promise<void>;
  showToast: (text: string, tone?: ToastMsg["tone"], undoId?: string, forceUndo?: boolean) => void;
}

export function useMemoryActions(deps: MemoryActionsDeps) {
  const {
    status,
    selectedProjectPath,
    selectedProjectPathRef,
    memoryLoadSeqRef,
    memoryDetail,
    setSelectedProjectPath,
    setMemoryDetail,
    setDistilling,
    setGitHookStatus,
    setTogglingGitHook,
    setView,
    loadProjectMemory,
    refresh,
    showToast,
  } = deps;

  const demoUndoSnapshotsRef = useRef<Record<string, ProjectMemoryDetail>>({});
  const inFlightRef = useRef<Set<string>>(new Set());
  const distillInFlightCountRef = useRef(0);
  const gitHookInFlightCountRef = useRef(0);
  const memoryDetailRef = useRef<ProjectMemoryDetail | null>(memoryDetail);
  memoryDetailRef.current = memoryDetail;

  const recomputeDemoDetail = useCallback((d: ProjectMemoryDetail): ProjectMemoryDetail => {
    const active = d.facts.filter((f) => !f.dismissed);
    const verified = active.filter((f) => f.status === "verified").length;
    const stale = active.filter((f) => f.status === "stale").length;
    const hall = active.filter((f) => f.status === "hallucinated").length;
    const conf = d.conflicts.length;
    const pinned = active.filter((f) => f.pinned).length;
    const penalty = hall * 12 + conf * 10 + Math.min(24, stale * 3);
    const trust = Math.max(15, Math.min(100, 100 - penalty));
    const autoFixable = active.filter(
      (f) => f.editable && f.suggested_fix?.confidence === "high"
    ).length;
    return {
      ...d,
      auto_fixable_count: autoFixable,
      summary: {
        ...d.summary,
        total_facts: active.length,
        verified_count: verified,
        stale_count: stale,
        hallucinated_count: hall,
        conflict_count: conf,
        pinned_count: pinned,
        trust_score: trust,
      },
    };
  }, []);


  const handlePinFact = useCallback(
    async (factId: string, pinned: boolean) => {
      const opKey = `pin:${factId}`;
      if (!IS_DEMO && inFlightRef.current.has(opKey)) return;
      const targetProj = selectedProjectPath;
      const prevPinned =
        memoryDetailRef.current?.facts.find((f) => f.id === factId)?.pinned ?? !pinned;
      setMemoryDetail((prev) => {
        if (!prev) return prev;
        const next = {
          ...prev,
          facts: prev.facts.map((f) => (f.id === factId ? { ...f, pinned } : f)),
        };
        return IS_DEMO ? recomputeDemoDetail(next) : next;
      });
      if (IS_DEMO) {
        showToast(pinned ? "已锁定为人工确认真相" : "已取消锁定");
        return;
      }
      inFlightRef.current.add(opKey);
      try {
        const msg = await invoke<string>("pin_memory_fact", { factId, pinned });
        showToast(msg);
        if (targetProj && selectedProjectPathRef.current === targetProj) {
          await loadProjectMemory(targetProj);
        }
        await refresh(true);
      } catch (e) {
        if (selectedProjectPathRef.current === targetProj) {
          setMemoryDetail((prev) =>
            prev
              ? {
                  ...prev,
                  facts: prev.facts.map((f) =>
                    f.id === factId ? { ...f, pinned: prevPinned } : f
                  ),
                }
              : prev
          );
        }
        showToast(`操作失败：${String(e)}`, "err");
      } finally {
        inFlightRef.current.delete(opKey);
      }
    },
    [loadProjectMemory, recomputeDemoDetail, refresh, selectedProjectPath, selectedProjectPathRef, showToast]
  );


  const handleDismissFact = useCallback(
    async (factId: string, dismissed: boolean) => {
      const opKey = `dismiss:${factId}`;
      if (!IS_DEMO && inFlightRef.current.has(opKey)) return;
      const targetProj = selectedProjectPath;
      const prevDismissed =
        memoryDetailRef.current?.facts.find((f) => f.id === factId)?.dismissed ?? !dismissed;
      setMemoryDetail((prev) => {
        if (!prev) return prev;
        const next = {
          ...prev,
          facts: prev.facts.map((f) => (f.id === factId ? { ...f, dismissed } : f)),
        };
        return IS_DEMO ? recomputeDemoDetail(next) : next;
      });
      if (IS_DEMO) {
        showToast(dismissed ? "已忽略此条记忆告警" : "已恢复显示此条记忆");
        return;
      }
      inFlightRef.current.add(opKey);
      try {
        const msg = await invoke<string>("dismiss_memory_fact", { factId, dismissed });
        showToast(msg);
        if (targetProj && selectedProjectPathRef.current === targetProj) {
          await loadProjectMemory(targetProj);
        }
        await refresh(true);
      } catch (e) {
        if (selectedProjectPathRef.current === targetProj) {
          setMemoryDetail((prev) =>
            prev
              ? {
                  ...prev,
                  facts: prev.facts.map((f) =>
                    f.id === factId ? { ...f, dismissed: prevDismissed } : f
                  ),
                }
              : prev
          );
        }
        showToast(`操作失败：${String(e)}`, "err");
      } finally {
        inFlightRef.current.delete(opKey);
      }
    },
    [loadProjectMemory, recomputeDemoDetail, refresh, selectedProjectPath, selectedProjectPathRef, showToast]
  );


  const handleDistillWithLlm = useCallback(async () => {
    const targetProj = selectedProjectPath;
    if (!targetProj) return;
    if (IS_DEMO) {
      showToast("已展示 AI 深度提炼后的关键记忆", "info");
      return;
    }
    const opKey = `distill:${targetProj}`;
    if (inFlightRef.current.has(opKey)) return;
    inFlightRef.current.add(opKey);
    distillInFlightCountRef.current += 1;
    const loadSeq = ++memoryLoadSeqRef.current;
    setDistilling(true);
    try {
      const updated = await invoke<ProjectMemoryDetail>("distill_project_memory", {
        projectPath: targetProj,
      });
      if (selectedProjectPathRef.current === targetProj) {
        if (memoryLoadSeqRef.current === loadSeq) {
          setMemoryDetail(updated);
        } else {
          void loadProjectMemory(targetProj);
        }
      }
      showToast("AI 深度提炼与语义验真已完成，结果已缓存到本地");
    } catch (e) {
      showToast(`AI 提炼失败：${String(e)}`, "err");
    } finally {
      inFlightRef.current.delete(opKey);
      distillInFlightCountRef.current = Math.max(0, distillInFlightCountRef.current - 1);
      if (distillInFlightCountRef.current === 0) {
        setDistilling(false);
      }
    }
  }, [
    loadProjectMemory,
    memoryLoadSeqRef,
    selectedProjectPath,
    selectedProjectPathRef,
    setDistilling,
    setMemoryDetail,
    showToast,
  ]);


  const handleRemoveMemoryLine = useCallback(
    async (
      sourcePath: string,
      lineNumber: number,
      dryRun: boolean,
      expectedOldLine?: string | null,
      expectedFileSha256?: string | null
    ): Promise<boolean> => {
      if (IS_DEMO) {
        if (dryRun) {
          showToast(`预览：将删除第 ${lineNumber} 行`, "info");
          return true;
        }
        if (memoryDetail) {
          const uid = `undo-demo-${Date.now().toString(36)}`;
          demoUndoSnapshotsRef.current[uid] = memoryDetail;
          const shortName = sourcePath.split("/").pop() ?? sourcePath;
          const nextFacts = memoryDetail.facts.filter(
            (f) => !(f.source_path === sourcePath && f.line_number === lineNumber)
          );
          const next = recomputeDemoDetail({
            ...memoryDetail,
            facts: nextFacts,
            undo_history: [
              {
                id: uid,
                project_path: memoryDetail.summary.path,
                timestamp: new Date().toISOString(),
                action_kind: "delete",
                summary: `删除 ${shortName} 第 ${lineNumber} 行`,
                files: [{ target_path: sourcePath, backup_path: "", existed_before: true }],
                undone: false,
              },
              ...(memoryDetail.undo_history ?? []),
            ],
          });
          setMemoryDetail(next);
          showToast(`已删除第 ${lineNumber} 行`, "ok", uid);
        }
        return true;
      }
      const targetProj = selectedProjectPath;
      const opKey = `remove-line:${sourcePath}:${lineNumber}`;
      if (inFlightRef.current.has(opKey)) return false;
      inFlightRef.current.add(opKey);
      try {
        const res = await invoke<MemoryLineEditResult>("remove_memory_fact_line", {
          sourcePath,
          lineNumber,
          dryRun,
          projectPath: targetProj || null,
          expectedOldLine: expectedOldLine ?? null,
          expectedFileSha256: expectedFileSha256 ?? null,
        });
        showToast(res.message, dryRun ? "info" : "ok", dryRun ? undefined : (res.undo_id ?? undefined));
        if (!dryRun && targetProj && selectedProjectPathRef.current === targetProj) {
          await loadProjectMemory(targetProj, true);
          await refresh(true);
        }
        return true;
      } catch (e) {
        showToast(`删除行失败：${String(e)}`, "err");
        return false;
      } finally {
        inFlightRef.current.delete(opKey);
      }
    },
    [loadProjectMemory, memoryDetail, recomputeDemoDetail, refresh, selectedProjectPath, selectedProjectPathRef, showToast]
  );


  const handleFindCrossFileSync = useCallback(
    async (
      excludePath: string,
      oldToken: string,
      newToken: string
    ): Promise<CrossFileSyncCandidate[]> => {
      if (!selectedProjectPath || !oldToken || oldToken === newToken) return [];
      if (IS_DEMO) {
        if (oldToken.includes("legacy_dispatcher.py")) {
          return [
            {
              path: "/Users/dev/workPlace/crawlab/CLAUDE.md",
              label: "CLAUDE.md",
              line_number: 29,
              old_line: `- 调度入口参考 \`${oldToken}\` 与状态机约定。`,
              new_line: `- 调度入口参考 \`${newToken}\` 与状态机约定。`,
            },
          ];
        }
        if (oldToken.includes("npm run")) {
          return [
            {
              path: "/Users/dev/workPlace/crawlab/CLAUDE.md",
              label: "CLAUDE.md",
              line_number: 64,
              old_line: `- 前端验收执行 \`${oldToken}\`。`,
              new_line: `- 前端验收执行 \`${newToken}\`。`,
            },
          ];
        }
        return [];
      }
      if (!IS_TAURI) return [];
      try {
        return await invoke<CrossFileSyncCandidate[]>("find_memory_cross_file_sync", {
          projectPath: selectedProjectPath,
          excludePath,
          oldToken,
          newToken,
        });
      } catch {
        return [];
      }
    },
    [selectedProjectPath]
  );


  const handleReplaceMemoryLine = useCallback(
    async (
      sourcePath: string,
      lineNumber: number,
      newLine: string,
      syncItems: CrossFileSyncItem[],
      expectedOldLine?: string | null,
      expectedFileSha256?: string | null
    ): Promise<boolean> => {
      if (!selectedProjectPath) return false;
      if (IS_DEMO) {
        if (!memoryDetail) return false;
        const uid = `undo-demo-${Date.now().toString(36)}`;
        demoUndoSnapshotsRef.current[uid] = memoryDetail;
        const cleaned = newLine.replace(/^[-*>]\s*/, "").trim();
        const shortName = sourcePath.split("/").pop() ?? sourcePath;
        const nextFacts = memoryDetail.facts.map((f) => {
          if (f.source_path === sourcePath && f.line_number === lineNumber) {
            return {
              ...f,
              title: cleaned.slice(0, 48),
              detail: cleaned,
              status: "verified",
              evidence: "已按当前仓库事实修正并核验通过",
              suggested_fix: null,
              fix_prompt: null,
              referenced_paths: f.referenced_paths.map((pc) => ({ ...pc, exists: true })),
              context_lines: f.context_lines?.map((cl) =>
                cl.is_match ? { ...cl, text: newLine } : cl
              ),
            };
          }
          return f;
        });
        const touchedFiles = [sourcePath, ...syncItems.map((s) => s.path)];
        const summary =
          syncItems.length > 0
            ? `改写 ${shortName} 并同步 ${syncItems.length} 处引用`
            : `改写 ${shortName} 第 ${lineNumber} 行`;
        const next = recomputeDemoDetail({
          ...memoryDetail,
          facts: nextFacts,
          undo_history: [
            {
              id: uid,
              project_path: memoryDetail.summary.path,
              timestamp: new Date().toISOString(),
              action_kind: "replace",
              summary,
              files: touchedFiles.map((p) => ({
                target_path: p,
                backup_path: "",
                existed_before: true,
              })),
              undone: false,
            },
            ...(memoryDetail.undo_history ?? []),
          ],
        });
        setMemoryDetail(next);
        showToast(
          syncItems.length > 0
            ? `已更新 ${1 + syncItems.length} 处记忆`
            : `已更新 ${shortName} 第 ${lineNumber} 行`,
          "ok",
          uid
        );
        return true;
      }
      const targetProj = selectedProjectPath;
      const opKey = `replace-line:${sourcePath}:${lineNumber}`;
      if (inFlightRef.current.has(opKey)) return false;
      inFlightRef.current.add(opKey);
      try {
        const res = await invoke<MemoryMutationResult>("replace_memory_fact_line", {
          projectPath: targetProj,
          sourcePath,
          lineNumber,
          newLine,
          syncItems,
          dryRun: false,
          expectedOldLine: expectedOldLine ?? null,
          expectedFileSha256: expectedFileSha256 ?? null,
        });
        showToast(res.message, "ok", res.undo_id ?? undefined);
        if (selectedProjectPathRef.current === targetProj) {
          await loadProjectMemory(targetProj, true);
        }
        await refresh(true);
        return true;
      } catch (e) {
        showToast(`更新失败：${String(e)}`, "err");
        return false;
      } finally {
        inFlightRef.current.delete(opKey);
      }
    },
    [loadProjectMemory, memoryDetail, recomputeDemoDetail, refresh, selectedProjectPath, selectedProjectPathRef, showToast]
  );


  const handleResolveMemoryConflict = useCallback(
    async (
      winnerFactId: string,
      loserFactId: string,
      customReplacement: string | null,
      dryRun: boolean
    ): Promise<MemoryMutationResult | null> => {
      if (!selectedProjectPath) return null;
      if (IS_DEMO) {
        if (!memoryDetail) return null;
        const winner = memoryDetail.facts.find((f) => f.id === winnerFactId);
        const loser = memoryDetail.facts.find((f) => f.id === loserFactId);
        if (!winner || !loser || !loser.line_number) {
          showToast("无法定位待修正文档行", "err");
          return null;
        }
        const oldLine =
          loser.suggested_fix?.original_line ??
          loser.context_lines?.find((c) => c.is_match)?.text ??
          `- ${loser.detail}`;
        const nextLine =
          customReplacement?.trim() ||
          (winner.detail.toLowerCase().includes("pnpm") && oldLine.includes("npm")
            ? oldLine.replace(/npm/g, "pnpm")
            : `- ${winner.detail}`);
        const diff = {
          path: loser.source_path,
          label: loser.source_label,
          line_number: loser.line_number,
          old_line: oldLine,
          new_line: nextLine,
        };
        if (dryRun) {
          return {
            ok: true,
            dry_run: true,
            undo_id: null,
            changed_files: [loser.source_path],
            diffs: [diff],
            message: `预览：将更新 ${loser.source_label}`,
          };
        }
        const uid = `undo-demo-${Date.now().toString(36)}`;
        demoUndoSnapshotsRef.current[uid] = memoryDetail;
        const cleaned = nextLine.replace(/^[-*>]\s*/, "").trim();
        const nextFacts = memoryDetail.facts.map((f) => {
          if (f.id === winnerFactId) {
            return { ...f, pinned: true, status: "verified", evidence: "已裁决为项目真相并锁定" };
          }
          if (f.id === loserFactId) {
            return {
              ...f,
              title: cleaned.slice(0, 48),
              detail: cleaned,
              status: "verified",
              evidence: `已按 ${winner.source_label} 裁决结果同步更新`,
              suggested_fix: null,
              fix_prompt: null,
              context_lines: f.context_lines?.map((cl) =>
                cl.is_match ? { ...cl, text: nextLine } : cl
              ),
            };
          }
          return f;
        });
        const nextConflicts = memoryDetail.conflicts.filter(
          (c) =>
            !(
              (c.left_fact_id === winnerFactId && c.right_fact_id === loserFactId) ||
              (c.right_fact_id === winnerFactId && c.left_fact_id === loserFactId)
            )
        );
        const next = recomputeDemoDetail({
          ...memoryDetail,
          facts: nextFacts,
          conflicts: nextConflicts,
          undo_history: [
            {
              id: uid,
              project_path: memoryDetail.summary.path,
              timestamp: new Date().toISOString(),
              action_kind: "conflict",
              summary: `以 ${winner.source_label} 为准更新 ${loser.source_label}`,
              files: [
                { target_path: loser.source_path, backup_path: "", existed_before: true },
              ],
              undone: false,
            },
            ...(memoryDetail.undo_history ?? []),
          ],
        });
        setMemoryDetail(next);
        showToast(`已裁决冲突并更新 ${loser.source_label}`, "ok", uid);
        return {
          ok: true,
          dry_run: false,
          undo_id: uid,
          changed_files: [loser.source_path],
          diffs: [diff],
          message: `已更新 ${loser.source_label}`,
        };
      }
      const targetProj = selectedProjectPath;
      const opKey = `conflict:${winnerFactId}:${loserFactId}`;
      if (inFlightRef.current.has(opKey)) return null;
      inFlightRef.current.add(opKey);
      try {
        const res = await invoke<MemoryMutationResult>("resolve_memory_conflict_cmd", {
          projectPath: targetProj,
          winnerFactId,
          loserFactId,
          customReplacement,
          dryRun,
        });
        if (!dryRun) {
          showToast(res.message, "ok", res.undo_id ?? undefined);
          if (selectedProjectPathRef.current === targetProj) {
            await loadProjectMemory(targetProj);
          }
          await refresh(true);
        }
        return res;
      } catch (e) {
        showToast(`冲突裁决失败：${String(e)}`, "err");
        return null;
      } finally {
        inFlightRef.current.delete(opKey);
      }
    },
    [loadProjectMemory, memoryDetail, recomputeDemoDetail, refresh, selectedProjectPath, selectedProjectPathRef, showToast]
  );


  const handleBatchFixMemory = useCallback(
    async (items: BatchFixItem[]): Promise<boolean> => {
      if (!selectedProjectPath || items.length === 0) return false;
      if (IS_DEMO) {
        if (!memoryDetail) return false;
        const uid = `undo-demo-${Date.now().toString(36)}`;
        demoUndoSnapshotsRef.current[uid] = memoryDetail;
        const map = new Map(items.map((it) => [`${it.source_path}:${it.line_number}`, it.new_line]));
        const nextFacts = memoryDetail.facts.map((f) => {
          const key = `${f.source_path}:${f.line_number ?? 0}`;
          const rep = map.get(key);
          if (!rep) return f;
          const cleaned = rep.replace(/^[-*>]\s*/, "").trim();
          return {
            ...f,
            title: cleaned.slice(0, 48),
            detail: cleaned,
            status: "verified",
            evidence: "已通过批量修复更新并核验通过",
            suggested_fix: null,
            fix_prompt: null,
            referenced_paths: f.referenced_paths.map((pc) => ({ ...pc, exists: true })),
            context_lines: f.context_lines?.map((cl) =>
              cl.is_match ? { ...cl, text: rep } : cl
            ),
          };
        });
        const next = recomputeDemoDetail({
          ...memoryDetail,
          facts: nextFacts,
          undo_history: [
            {
              id: uid,
              project_path: memoryDetail.summary.path,
              timestamp: new Date().toISOString(),
              action_kind: "batch",
              summary: `批量修复 ${items.length} 处记忆漂移`,
              files: Array.from(new Set(items.map((i) => i.source_path))).map((p) => ({
                target_path: p,
                backup_path: "",
                existed_before: true,
              })),
              undone: false,
            },
            ...(memoryDetail.undo_history ?? []),
          ],
        });
        setMemoryDetail(next);
        showToast(`已批量修复 ${items.length} 处记忆`, "ok", uid);
        return true;
      }
      const targetProj = selectedProjectPath;
      const opKey = `batch-fix:${targetProj}`;
      if (inFlightRef.current.has(opKey)) return false;
      inFlightRef.current.add(opKey);
      try {
        const res = await invoke<MemoryMutationResult>("batch_fix_memory_facts", {
          projectPath: targetProj,
          items,
          dryRun: false,
        });
        showToast(res.message, "ok", res.undo_id ?? undefined);
        if (selectedProjectPathRef.current === targetProj) {
          await loadProjectMemory(targetProj);
        }
        await refresh(true);
        return true;
      } catch (e) {
        showToast(`批量修复失败：${String(e)}`, "err");
        return false;
      } finally {
        inFlightRef.current.delete(opKey);
      }
    },
    [loadProjectMemory, memoryDetail, recomputeDemoDetail, refresh, selectedProjectPath, selectedProjectPathRef, showToast]
  );


  const handleAnalyzeMemoryFact = useCallback(
    async (factId: string): Promise<MemoryFactAnalysis | null> => {
      if (!selectedProjectPath) return null;
      if (IS_DEMO) {
        const f = memoryDetail?.facts.find((x) => x.id === factId);
        const orig =
          f?.suggested_fix?.original_line ??
          f?.context_lines?.find((c) => c.is_match)?.text ??
          `- ${f?.detail ?? ""}`;
        const isEn = !/[\u4e00-\u9fff]/.test(orig) && /[a-zA-Z]{6,}/.test(orig);
        if (factId === "fact-en-1") {
          return {
            fact_id: factId,
            original_line: orig,
            detected_lang: "en",
            zh_translation:
              "对应的 Web 端逻辑必须使用 TS/JS 编写在 `frontend/web/legacy_src/` 目录下，并与 Go gRPC Schema 保持一致。",
            verdict: "outdated",
            analysis:
              "这条英文规范包含两层要求：前端使用 TS/JS 编写、与 Go gRPC 协议对齐。经核验，仓库中已不存在 `frontend/web/legacy_src/`，实际前端代码位于 `frontend/` 目录。",
            recommended_action: "rewrite",
            recommended_direction:
              "保留 TS/JS 与 Go gRPC 同步约束，将路径修正为当前真实的 `frontend/src/`。",
            model_used: "DeepSeek / deepseek-reasoner",
            latency_ms: 528,
          };
        }
        return {
          fact_id: factId,
          original_line: orig,
          detected_lang: isEn ? "en" : "zh",
          zh_translation: isEn
            ? `中文释义：${f?.detail ?? orig}`
            : f?.detail ?? orig,
          verdict:
            f?.status === "hallucinated"
              ? "incorrect"
              : f?.status === "stale" || f?.status === "conflict"
              ? "outdated"
              : "accurate",
          analysis:
            f?.evidence ??
            "已结合当前仓库文件索引、技术栈与包管理器锚点完成交叉核验。",
          recommended_action:
            f?.status === "verified" ? "keep" : f?.editable ? "rewrite" : "promote",
          recommended_direction:
            f?.suggested_fix
              ? `建议将 \`${f.suggested_fix.old_token}\` 更新为 \`${f.suggested_fix.new_token}\`，并保留原句其他约束。`
              : "可输入具体修改意见让 AI 精准调整表述或路径。",
          model_used: "DeepSeek / deepseek-reasoner",
          latency_ms: 462,
        };
      }
      try {
        return await invoke<MemoryFactAnalysis>("analyze_memory_fact", {
          projectPath: selectedProjectPath,
          factId,
        });
      } catch (e) {
        showToast(`AI 解析失败：${String(e)}`, "err");
        return null;
      }
    },
    [memoryDetail, selectedProjectPath, showToast]
  );


  const handleDraftMemoryRewrite = useCallback(
    async (
      factId: string,
      userInstruction?: string | null,
      currentDraft?: string | null,
      previousAnalysis?: string | null
    ): Promise<MemoryRewriteDraft | null> => {
      if (!selectedProjectPath) return null;
      if (IS_DEMO) {
        const f = memoryDetail?.facts.find((x) => x.id === factId);
        const orig =
          f?.suggested_fix?.original_line ??
          f?.context_lines?.find((c) => c.is_match)?.text ??
          `- ${f?.detail ?? ""}`;
        const base = currentDraft?.trim() || orig;
        const instr = userInstruction?.trim() || "";
        const wantZh = /中文|翻译成中|改为中/.test(instr);
        const pathMatch = instr.match(/([A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+)/);

        let suggested = base;
        let zhPreview: string | null = null;
        let reason = "已结合仓库事实完成改写";

        if (factId === "fact-en-1") {
          const targetPath = pathMatch ? pathMatch[1] : "frontend/src/";
          const strictTs = /typescript|仅.*ts|只用.*ts/i.test(instr);
          if (wantZh) {
            suggested = `- 对应的 Web 端逻辑必须使用 ${strictTs ? "TypeScript" : "TS/JS"} 编写在 \`${targetPath}\` 下，并与 Go gRPC Schema 保持一致。`;
            zhPreview = suggested.replace(/^-\s*/, "");
            reason = `已按意见改为中文并将路径更新为 ${targetPath}`;
          } else {
            suggested = `- The matching Web-side logic must be written in ${strictTs ? "TypeScript" : "TS/JS"} under \`${targetPath}\` and stay aligned with Go gRPC schemas.`;
            zhPreview = `对应的 Web 端逻辑必须使用 ${strictTs ? "TypeScript" : "TS/JS"} 编写在 \`${targetPath}\` 目录下，并与 Go gRPC Schema 保持一致。`;
            reason = instr
              ? `已保留英文并将路径更新为 ${targetPath}${strictTs ? " · 限定 TypeScript" : ""}`
              : `已将失效路径更新为 ${targetPath} 并保留英文原文结构`;
          }
        } else if (f?.suggested_fix && !instr) {
          suggested = f.suggested_fix.replacement_line;
          zhPreview = suggested.replace(/^[-*]\s*/, "");
          reason = "已对照仓库真实文件索引与锁文件改写";
        } else {
          suggested = pathMatch
            ? base.replace(/`[^`]+\/[^`]+`/, `\`${pathMatch[1]}\``)
            : instr
            ? `${base.replace(/[。.]$/, "")} · ${instr.slice(0, 32)}。`
            : `${base.replace(/[。.]$/, "")}，并与当前仓库结构保持一致。`;
          zhPreview = suggested.replace(/^[-*]\s*/, "");
          reason = instr ? `已按意见「${instr.slice(0, 24)}」改写` : "已结合仓库事实改写";
        }

        return {
          fact_id: factId,
          original_line: orig,
          suggested_line: suggested,
          zh_preview: zhPreview,
          reason,
          model_used: "DeepSeek / deepseek-chat",
          latency_ms: 386,
        };
      }
      try {
        return await invoke<MemoryRewriteDraft>("draft_memory_rewrite", {
          projectPath: selectedProjectPath,
          factId,
          userInstruction: userInstruction ?? null,
          currentDraft: currentDraft ?? null,
          previousAnalysis: previousAnalysis ?? null,
        });
      } catch (e) {
        showToast(`AI 改写失败：${String(e)}`, "err");
        return null;
      }
    },
    [memoryDetail, selectedProjectPath, showToast]
  );


  const handlePromoteMemoryToDoc = useCallback(
    async (
      targetRelPath: string,
      contentLine: string,
      dismissFactId: string | null
    ): Promise<boolean> => {
      if (!selectedProjectPath) return false;
      if (IS_DEMO) {
        if (!memoryDetail) return false;
        const uid = `undo-demo-${Date.now().toString(36)}`;
        demoUndoSnapshotsRef.current[uid] = memoryDetail;
        const clean = contentLine.replace(/^[-*]\s*/, "").trim();
        const targetPath = `${memoryDetail.summary.path}/${targetRelPath}`;
        const promotedFact = {
          id: `fact-promoted-${Date.now().toString(36)}`,
          category: "decision",
          title: clean.slice(0, 48),
          detail: clean,
          source_id: "src-agents",
          source_kind: "instruction",
          source_label: targetRelPath,
          source_path: targetPath,
          line_number: 98,
          updated_at: new Date().toISOString(),
          status: "verified",
          evidence: `已沉淀至 ${targetRelPath}`,
          referenced_paths: [],
          context_lines: [
            { line_number: 97, text: "## 项目关键记忆", is_match: false },
            { line_number: 98, text: `- ${clean}`, is_match: true },
          ],
          pinned: false,
          dismissed: false,
          origin: "deterministic",
          fix_prompt: null,
          editable: true,
          suggested_fix: null,
        };
        const nextFacts = [
          promotedFact,
          ...memoryDetail.facts.map((f) =>
            dismissFactId && f.id === dismissFactId ? { ...f, dismissed: true } : f
          ),
        ];
        const next = recomputeDemoDetail({
          ...memoryDetail,
          facts: nextFacts,
          undo_history: [
            {
              id: uid,
              project_path: memoryDetail.summary.path,
              timestamp: new Date().toISOString(),
              action_kind: "promote",
              summary: `沉淀关键记忆至 ${targetRelPath}`,
              files: [{ target_path: targetPath, backup_path: "", existed_before: true }],
              undone: false,
            },
            ...(memoryDetail.undo_history ?? []),
          ],
        });
        setMemoryDetail(next);
        showToast(`已写入 ${targetRelPath}`, "ok", uid);
        return true;
      }
      const targetProj = selectedProjectPath;
      const opKey = `promote:${targetProj}:${targetRelPath}`;
      if (inFlightRef.current.has(opKey)) return false;
      inFlightRef.current.add(opKey);
      try {
        const res = await invoke<MemoryMutationResult>("promote_memory_fact_to_doc", {
          projectPath: targetProj,
          targetRelPath,
          contentLine,
          dismissFactId,
          dryRun: false,
        });
        showToast(res.message, "ok", res.undo_id ?? undefined);
        if (selectedProjectPathRef.current === targetProj) {
          await loadProjectMemory(targetProj);
        }
        await refresh(true);
        return true;
      } catch (e) {
        showToast(`写入文档失败：${String(e)}`, "err");
        return false;
      } finally {
        inFlightRef.current.delete(opKey);
      }
    },
    [loadProjectMemory, memoryDetail, recomputeDemoDetail, refresh, selectedProjectPath, selectedProjectPathRef, showToast]
  );


  const handleUndoMemoryMutation = useCallback(
    async (undoId: string, force = false): Promise<"ok" | "conflict" | "error"> => {
      if (IS_DEMO) {
        const snap = demoUndoSnapshotsRef.current[undoId];
        if (snap) {
          const hist = (memoryDetail?.undo_history ?? snap.undo_history ?? []).map((h) =>
            h.id === undoId ? { ...h, undone: true } : h
          );
          setMemoryDetail({ ...snap, undo_history: hist });
          showToast("已撤销上次修改并恢复原文档");
          return "ok";
        }
        if (memoryDetail) {
          setMemoryDetail({
            ...memoryDetail,
            undo_history: (memoryDetail.undo_history ?? []).map((h) =>
              h.id === undoId ? { ...h, undone: true } : h
            ),
          });
          showToast("已撤销记录并恢复原文档");
          return "ok";
        }
        return "error";
      }
      const opKey = "undo-memory";
      if (inFlightRef.current.has(opKey)) return "error";
      inFlightRef.current.add(opKey);
      const targetProj = selectedProjectPath;
      try {
        const res = await invoke<MemoryMutationResult>("undo_memory_mutation", {
          undoId,
          force,
        });
        showToast(res.message);
        if (targetProj && selectedProjectPathRef.current === targetProj) {
          await loadProjectMemory(targetProj);
        }
        await refresh(true);
        return "ok";
      } catch (e) {
        const msg = String(e);
        const isHashConflict =
          !force &&
          (msg.includes("哈希") ||
            msg.includes("已被修改") ||
            msg.includes("已被后续修改") ||
            msg.includes("已变化") ||
            msg.includes("冲突") ||
            msg.toLowerCase().includes("modified") ||
            msg.toLowerCase().includes("force"));
        if (isHashConflict) {
          showToast("目标文件在撤销点后已修改，如需覆盖请点击强制恢复", "err", undoId, true);
          return "conflict";
        }
        showToast(`撤销失败：${msg}`, "err");
        return "error";
      } finally {
        inFlightRef.current.delete(opKey);
      }
    },
    [loadProjectMemory, memoryDetail, refresh, selectedProjectPath, selectedProjectPathRef, showToast]
  );


  const handleQueryProjectMemory = useCallback(
    async (query: string, useAi: boolean): Promise<MemoryQueryAnswer | null> => {
      if (!selectedProjectPath || !query.trim()) return null;
      if (IS_DEMO) {
        const demoHits = [
          {
            id: "hit-demo-1",
            source_label: "PROJECT_MEMORY.md",
            source_path: "/Users/dev/workPlace/acme-api/PROJECT_MEMORY.md",
            agent_label: "项目核心记忆",
            heading: "6.3 队列幂等与重试口径",
            line_start: 270,
            line_end: 273,
            snippet:
              "### 6.3 队列幂等与重试口径\n- 所有异步任务使用 `idempotency_key` 唯一索引去重，禁止跳过状态机直接写主表。\n- 失败任务采用指数退避重试 3 次，超限自动进入死信队列 `dead_letter_jobs`。",
            matched_terms: ["幂等", "重试", "死信队列"],
            score: 412,
            editable: true,
          },
          {
            id: "hit-demo-2",
            source_label: "PROJECT_MEMORY.md",
            source_path: "/Users/dev/workPlace/acme-api/PROJECT_MEMORY.md",
            agent_label: "项目核心记忆",
            heading: "2.2 归档流水线与对象存储规范",
            line_start: 385,
            line_end: 391,
            snippet:
              "- **scripts/export_snapshot.py**：导出加密快照并校验 SHA-256 清单\n- **scripts/sync_artifacts.py** → 对象存储桶 `acme-staging-artifacts` 前缀 `releases/`\n- 生产发布前必须执行数据库只读演练与回滚校验。",
            matched_terms: ["归档", "快照", "回滚"],
            score: 368,
            editable: true,
          },
          {
            id: "hit-demo-3",
            source_label: "docs/scheduler-architecture-v2.md",
            source_path: "/Users/dev/workPlace/acme-api/docs/scheduler-architecture-v2.md",
            agent_label: "项目文档",
            heading: "一、调度内核分层与前端构建约束",
            line_start: 4,
            line_end: 21,
            snippet:
              "1. Go 调度核心位于 `core/task/dispatcher.go` 与 `core/task/scheduler.go`\n2. 前端工作台位于 `frontend/`，统一使用 `pnpm` 管理依赖并执行 `pnpm run build`。",
            matched_terms: ["调度", "pnpm", "构建"],
            score: 342,
            editable: true,
          },
        ];
        return {
          query,
          mode: useAi ? "ai" : "search",
          answer_md: useAi
            ? "1. **异步队列幂等与重试规范**：\n   - 所有任务入队必须携带 `idempotency_key`，由状态机契约统一校验状态流转 [PROJECT_MEMORY.md · L270-273]。\n   - 重试超过 3 次自动路由至 `dead_letter_jobs`，并在管理台展示告警。\n\n2. **构建与发布流水线约束**：\n   - 前端统一锁定 `pnpm` workspace，发布前执行 `pnpm run build` 与类型检查 [docs/scheduler-architecture-v2.md · L4-21]。\n   - 归档产物通过 `scripts/export_snapshot.py` 校验哈希后上传至 `acme-staging-artifacts` [PROJECT_MEMORY.md · L385-391]。"
            : null,
          key_points: useAi
            ? [
                "异步任务通过 idempotency_key 保证严格幂等",
                "连续失败 3 次自动进入死信队列 dead_letter_jobs",
                "核心调度入口位于 core/task/dispatcher.go 与 core/task/scheduler.go",
                "前端构建与依赖管理统一锁定使用 pnpm workspace",
              ]
            : [],
          hits: demoHits,
          total_docs_scanned: 44,
          total_chunks_scanned: 1054,
          model_used: useAi ? "DeepSeek / deepseek-reasoner" : null,
          latency_ms: useAi ? 1180 : 42,
        };
      }
      try {
        return await invoke<MemoryQueryAnswer>("query_project_memory", {
          projectPath: selectedProjectPath,
          query,
          useAi,
        });
      } catch (e) {
        showToast(`记忆检索失败：${String(e)}`, "err");
        return null;
      }
    },
    [selectedProjectPath, showToast]
  );


  const handleExportGraphReport = useCallback(
    async (writeToRepo: boolean): Promise<GraphReportExportResult | null> => {
      if (!selectedProjectPath) return null;
      if (IS_DEMO) {
        const md = "# Demo · 项目知识图谱报告\n\n- 可信度评分：96 / 100\n- 核心枢纽：`crates/cage-core/src/memory.rs` · 被依赖 6\n";
        if (!writeToRepo) {
          await navigator.clipboard?.writeText(md).catch(() => {});
          showToast("已复制图谱报告");
        } else {
          showToast("已写入 GRAPH_REPORT.md");
        }
        return { markdown: md, written_path: writeToRepo ? "GRAPH_REPORT.md" : null, message: "ok" };
      }
      const targetProj = selectedProjectPath;
      try {
        const res = await invoke<GraphReportExportResult>("export_project_graph_report", {
          projectPath: targetProj,
          writeToRepo,
        });
        if (!writeToRepo) {
          await navigator.clipboard?.writeText(res.markdown).catch(() => {});
          showToast("已复制图谱报告");
        } else {
          showToast(res.message);
          if (selectedProjectPathRef.current === targetProj) {
            loadProjectMemory(targetProj);
          }
        }
        return res;
      } catch (e) {
        showToast(`导出图谱报告失败：${String(e)}`, "err");
        return null;
      }
    },
    [selectedProjectPath, selectedProjectPathRef, showToast, loadProjectMemory]
  );


  const handleTraceImpact = useCallback(
    async (target: string): Promise<ImpactReport | null> => {
      if (!selectedProjectPath || !target.trim()) return null;
      if (IS_DEMO) {
        return {
          query: target,
          matched_files: [target.includes("/") ? target : `crates/cage-core/src/${target}`],
          direct_dependents: [
            {
              path: "crates/cage-core/src/memory_qa.rs",
              community_label: "crates/cage-core",
              hop: 1,
              in_degree: 3,
              symbols: ["query_project_memory"],
              via: target,
            },
            {
              path: "crates/cage-core/src/mcp_server/mod.rs",
              community_label: "crates/cage-core",
              hop: 1,
              in_degree: 2,
              symbols: ["serve_stdio", "handle_jsonrpc_message"],
              via: target,
            },
            {
              path: "apps/desktop/src-tauri/src/lib.rs",
              community_label: "apps/desktop",
              hop: 1,
              in_degree: 1,
              symbols: ["run"],
              via: target,
            },
          ],
          transitive_dependents: [
            {
              path: "crates/cage-cli/src/main.rs",
              community_label: "crates/cage-cli",
              hop: 2,
              in_degree: 0,
              symbols: ["main"],
              via: "crates/cage-core/src/mcp_server/mod.rs",
            },
          ],
          direct_dependencies: [
            {
              path: "crates/cage-core/src/memory_graph/mod.rs",
              community_label: "crates/cage-core",
              hop: 1,
              in_degree: 4,
              symbols: ["analyze_code_architecture", "trace_code_impact"],
              via: target,
            },
          ],
          affected_communities: ["apps/desktop", "crates/cage-cli", "crates/cage-core"],
          total_blast_radius: 4,
          risk_level: "high",
          risk_reason: "高耦合节点，直接被 3 个文件依赖、间接波及 1 个文件",
          is_god_node: true,
          related_facts: (memoryDetail?.facts ?? []).slice(0, 2).map((f) => ({
            id: f.id,
            title: f.title,
            status: f.status,
            source_label: f.source_label,
            line_number: f.line_number,
          })),
        };
      }
      try {
        return await invoke<ImpactReport>("trace_project_impact", {
          projectPath: selectedProjectPath,
          target,
        });
      } catch (e) {
        showToast(`影响半径分析失败：${String(e)}`, "err");
        return null;
      }
    },
    [memoryDetail?.facts, selectedProjectPath, showToast]
  );


  const handlePreviewRuleSync = useCallback(
    async (
      canonicalRelPath: string | null,
      projectPathOverride?: string
    ): Promise<RuleSyncPlan | null> => {
      const targetProj = projectPathOverride ?? selectedProjectPathRef.current;
      if (!targetProj || isGlobalMemoryPath(targetProj)) return null;
      if (IS_DEMO) {
        const canon = canonicalRelPath ?? "AGENTS.md";
        return {
          project_path: targetProj,
          canonical_rel_path: canon,
          canonical_exists: true,
          canonical_line_count: 68,
          available_sources: ["AGENTS.md", "CLAUDE.md", "PROJECT_MEMORY.md"],
          targets: [
            {
              id: "claude",
              label: "CLAUDE.md",
              rel_path: "CLAUDE.md",
              exists: true,
              already_synced: true,
              in_sync: false,
              status: "outdated",
              changed_lines: 12,
            },
            {
              id: "gemini",
              label: "GEMINI.md",
              rel_path: "GEMINI.md",
              exists: false,
              already_synced: false,
              in_sync: false,
              status: "create",
              changed_lines: 70,
            },
            {
              id: "cursor",
              label: "Cursor Rule",
              rel_path: ".cursor/rules/cage-synced.mdc",
              exists: true,
              already_synced: true,
              in_sync: true,
              status: "in_sync",
              changed_lines: 0,
            },
            {
              id: "copilot",
              label: "Copilot Instructions",
              rel_path: ".github/copilot-instructions.md",
              exists: false,
              already_synced: false,
              in_sync: false,
              status: "create",
              changed_lines: 70,
            },
          ].filter((t) => t.rel_path !== canon),
        };
      }
      try {
        return await invoke<RuleSyncPlan>("preview_rule_sync", {
          projectPath: targetProj,
          canonicalRelPath,
        });
      } catch (e) {
        showToast(`规则同步预览失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast]
  );


  const handleApplyRuleSync = useCallback(
    async (
      canonicalRelPath: string | null,
      targetIds: string[],
      dryRun: boolean
    ): Promise<boolean> => {
      if (!selectedProjectPath) return false;
      if (IS_DEMO) {
        showToast(`已从 ${canonicalRelPath ?? "AGENTS.md"} 同步 ${targetIds.length} 份规则文件`);
        return true;
      }
      const targetProj = selectedProjectPath;
      const opKey = `rule-sync:${targetProj}`;
      if (inFlightRef.current.has(opKey)) return false;
      inFlightRef.current.add(opKey);
      try {
        const res = await invoke<MemoryMutationResult>("apply_rule_sync", {
          projectPath: targetProj,
          canonicalRelPath,
          targetIds,
          dryRun,
        });
        showToast(res.message, "ok", res.undo_id ?? undefined);
        if (selectedProjectPathRef.current === targetProj) {
          await loadProjectMemory(targetProj);
        }
        await refresh(true);
        return true;
      } catch (e) {
        showToast(`规则同步失败：${String(e)}`, "err");
        return false;
      } finally {
        inFlightRef.current.delete(opKey);
      }
    },
    [loadProjectMemory, refresh, selectedProjectPath, selectedProjectPathRef, showToast]
  );


  const handleToggleGitHook = useCallback(
    async (install: boolean) => {
      const targetProj = selectedProjectPath;
      if (!targetProj) return;
      if (IS_DEMO) {
        setGitHookStatus((prev) => (prev ? { ...prev, installed: install } : prev));
        showToast(install ? "已安装 post-commit 自动刷新钩子" : "已移除 post-commit 钩子");
        return;
      }
      const opKey = `git-hook:${targetProj}`;
      if (inFlightRef.current.has(opKey)) return;
      inFlightRef.current.add(opKey);
      gitHookInFlightCountRef.current += 1;
      setTogglingGitHook(true);
      try {
        const res = install
          ? await invoke<MemoryGitHookResult>("install_memory_git_hook", {
              projectPath: targetProj,
              dryRun: false,
            })
          : await invoke<MemoryGitHookResult>("uninstall_memory_git_hook", {
              projectPath: targetProj,
            });
        showToast(res.message);
        const st = await invoke<MemoryGitHookStatus>("get_memory_git_hook_status", {
          projectPath: targetProj,
        });
        if (selectedProjectPathRef.current === targetProj) {
          setGitHookStatus(st);
        }
      } catch (e) {
        showToast(`操作 Git 钩子失败：${String(e)}`, "err");
      } finally {
        inFlightRef.current.delete(opKey);
        gitHookInFlightCountRef.current = Math.max(0, gitHookInFlightCountRef.current - 1);
        if (gitHookInFlightCountRef.current === 0) {
          setTogglingGitHook(false);
        }
      }
    },
    [selectedProjectPath, selectedProjectPathRef, setGitHookStatus, setTogglingGitHook, showToast]
  );


  const handleAnalyzeDiffImpact = useCallback(
    async (baseRef?: string | null, stagedOnly = false): Promise<GitDiffImpactReport | null> => {
      if (!selectedProjectPath || isGlobalMemoryPath(selectedProjectPath)) return null;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        return {
          ...mod.DEMO_DIFF_IMPACT,
          base_ref: stagedOnly ? "staged" : baseRef ?? "working-tree",
        };
      }
      try {
        return await invoke<GitDiffImpactReport>("analyze_project_diff_impact", {
          projectPath: selectedProjectPath,
          baseRef: baseRef ?? null,
          stagedOnly,
        });
      } catch (e) {
        showToast(`未提交改动体检失败：${String(e)}`, "err");
        return null;
      }
    },
    [selectedProjectPath, showToast]
  );


  const handleOpenProjectMemory = useCallback(
    (projectPath: string) => {
      if (!projectPath || projectPath === "unknown") return;
      const projects = status?.memory_overview.projects ?? [];
      const match =
        projects.find((p) => p.path === projectPath) ??
        projects.find((p) => projectPath.endsWith(`/${p.name}`) || p.name === projectPath);
      setSelectedProjectPath(match ? match.path : projectPath);
      setView("memory");
    },
    [status]
  );


  const handleHarvestCandidates = useCallback(
    async (useAi: boolean): Promise<CandidateHarvestResult | null> => {
      if (!selectedProjectPath || isGlobalMemoryPath(selectedProjectPath)) return null;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        return {
          ...mod.DEMO_HARVEST_CANDIDATES,
          mode: useAi ? "ai" : "deterministic",
        };
      }
      try {
        return await invoke<CandidateHarvestResult>("harvest_project_memory_candidates", {
          projectPath: selectedProjectPath,
          useAi,
        });
      } catch (e) {
        showToast(`会话记忆扫描失败：${String(e)}`, "err");
        return null;
      }
    },
    [selectedProjectPath, showToast]
  );


  const handleApproveCandidate = useCallback(
    async (
      candidateId: string,
      targetRelPath: string,
      contentLine: string,
      alsoSyncAll: boolean
    ): Promise<boolean> => {
      if (!selectedProjectPath) return false;
      if (IS_DEMO) {
        showToast(`已写入 ${targetRelPath} 并同步至全 Agent`);
        return true;
      }
      const targetProj = selectedProjectPath;
      const opKey = `approve-candidate:${candidateId}`;
      if (inFlightRef.current.has(opKey)) return false;
      inFlightRef.current.add(opKey);
      try {
        const res = await invoke<CandidateApproveResult>("approve_project_memory_candidate", {
          projectPath: targetProj,
          candidateId,
          targetRelPath,
          contentLine,
          alsoSyncAll,
        });
        showToast(res.message, "ok", res.undo_id ?? undefined);
        if (selectedProjectPathRef.current === targetProj) {
          await loadProjectMemory(targetProj);
        }
        await refresh(true);
        return true;
      } catch (e) {
        showToast(`批准写入失败：${String(e)}`, "err");
        return false;
      } finally {
        inFlightRef.current.delete(opKey);
      }
    },
    [loadProjectMemory, refresh, selectedProjectPath, selectedProjectPathRef, showToast]
  );


  const handleDismissCandidate = useCallback(
    async (candidateId: string): Promise<boolean> => {
      if (IS_DEMO) {
        showToast("已忽略该候选记忆", "info");
        return true;
      }
      try {
        const msg = await invoke<string>("dismiss_project_memory_candidate", { candidateId });
        showToast(msg, "info");
        return true;
      } catch (e) {
        showToast(`忽略失败：${String(e)}`, "err");
        return false;
      }
    },
    [showToast]
  );


  return {
    recomputeDemoDetail,
    handlePinFact,
    handleDismissFact,
    handleDistillWithLlm,
    handleRemoveMemoryLine,
    handleFindCrossFileSync,
    handleReplaceMemoryLine,
    handleResolveMemoryConflict,
    handleBatchFixMemory,
    handleAnalyzeMemoryFact,
    handleDraftMemoryRewrite,
    handlePromoteMemoryToDoc,
    handleUndoMemoryMutation,
    handleQueryProjectMemory,
    handleExportGraphReport,
    handleTraceImpact,
    handlePreviewRuleSync,
    handleApplyRuleSync,
    handleToggleGitHook,
    handleAnalyzeDiffImpact,
    handleOpenProjectMemory,
    handleHarvestCandidates,
    handleApproveCandidate,
    handleDismissCandidate,
  };
}
