import { useCallback } from "react";
import { invoke } from "@tauri-apps/api/core";
import { loadDemoData } from "../../demoLoader";
import { IS_DEMO, IS_TAURI, isGlobalMemoryPath } from "../../lib/demoDlp";
import type {
  ClaudeIgnoreApplyResult,
  ContextDietReport,
  MemoryGitHookResult,
  MemoryGitHookStatus,
  PolicyCheckReport,
  PreCommitGateReport,
  RepoPolicyReport,
  RepoPolicySpec,
  StagedSecretsReport,
} from "../../types";
import type { SecurityActionsDeps } from "../useSecurityActions";

export function usePolicyGateActions(deps: SecurityActionsDeps) {
  const { showToast } = deps;

  const handleCheckRepoPolicy = useCallback(
    async (
      projectPath: string,
      cmd?: string,
      writePath?: string,
      mcpCall?: string
    ): Promise<PolicyCheckReport | null> => {
      if (!projectPath || isGlobalMemoryPath(projectPath)) return null;
      if (IS_DEMO) {
        const checks: PolicyCheckReport["checks"] = [];
        if (cmd?.trim()) {
          const blocked = /rm\s+-rf|curl.*\|.*sh|git\s+push\s+--force/i.test(cmd);
          checks.push({
            kind: "command",
            target: cmd.trim(),
            decision: blocked ? "block" : "allow",
            rule_id: blocked ? "CAGE-001" : null,
            reason: blocked ? "命中高危命令拦截规则" : "命令符合当前护栏与仓级策略",
          });
        }
        if (writePath?.trim()) {
          const blocked = /\.env|\.git\/|id_rsa/i.test(writePath);
          checks.push({
            kind: "write",
            target: writePath.trim(),
            decision: blocked ? "block" : "allow",
            rule_id: blocked ? "CAGE-POLICY-WRITE" : null,
            reason: blocked ? "目标位于仓级受保护写入路径" : "允许写入当前工作区路径",
          });
        }
        if (mcpCall?.trim()) {
          const blocked = /delete|drop|exec/i.test(mcpCall);
          checks.push({
            kind: "mcp",
            target: mcpCall.trim(),
            decision: blocked ? "block" : "allow",
            rule_id: blocked ? "CAGE-GW-TOOL-DENY" : null,
            reason: blocked ? "命中 MCP 工具防火墙拒绝规则" : "允许通过 MCP 网关调用",
          });
        }
        const overall = checks.some((c) => c.decision === "block")
          ? "block"
          : checks.some((c) => c.decision === "approve")
          ? "approve"
          : checks.some((c) => c.decision === "warn")
          ? "warn"
          : "allow";
        return {
          project_path: projectPath,
          trust_state: "trusted",
          policy_exists: true,
          overall_decision: overall,
          checks,
        };
      }
      if (!IS_TAURI) return null;
      try {
        return await invoke<PolicyCheckReport>("check_repo_policy_cmd", {
          projectPath,
          cmd: cmd?.trim() || null,
          writePath: writePath?.trim() || null,
          mcpCall: mcpCall?.trim() || null,
        });
      } catch (e) {
        showToast(`策略模拟检查失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast]
  );

  const handleScanStagedSecrets = useCallback(
    async (projectPath: string, baseRef?: string): Promise<StagedSecretsReport | null> => {
      if (!projectPath) return null;
      if (IS_DEMO) {
        return {
          repo_path: projectPath,
          mode: baseRef || "staged",
          scanned_files: 4,
          skipped_ignored_files: 1,
          findings: [],
        };
      }
      if (!IS_TAURI) return null;
      try {
        return await invoke<StagedSecretsReport>("scan_staged_secrets_cmd", {
          projectPath,
          baseRef: baseRef ?? null,
        });
      } catch (e) {
        showToast(`差异密钥扫描失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast]
  );

  const handleRunPreCommitGate = useCallback(
    async (projectPath: string): Promise<PreCommitGateReport | null> => {
      if (!projectPath) return null;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        const rep = { ...mod.DEMO_PRE_COMMIT_GATE, repo_path: projectPath };
        showToast(
          rep.passed ? "提交门禁通过" : `提交门禁发现 ${rep.blocked_reasons.length} 项阻断风险`,
          rep.passed ? "ok" : "err"
        );
        return rep;
      }
      if (!IS_TAURI) return null;
      try {
        const rep = await invoke<PreCommitGateReport>("run_pre_commit_gate_cmd", {
          projectPath,
          failOnBrokenMemory: false,
        });
        showToast(
          rep.passed ? "提交门禁扫描通过" : `提交门禁拦截 · ${rep.blocked_reasons.length} 项风险`,
          rep.passed ? "ok" : "err"
        );
        return rep;
      } catch (e) {
        showToast(`提交门禁扫描失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast]
  );

  const handleGetPreCommitHookStatus = useCallback(
    async (projectPath: string): Promise<MemoryGitHookStatus | null> => {
      if (!projectPath) return null;
      if (IS_DEMO) {
        return {
          project_path: projectPath,
          is_git_repo: true,
          hook_path: `${projectPath}/.git/hooks/pre-commit`,
          installed: true,
          has_other_hooks: false,
          cli_bin: "/usr/local/bin/cage",
          graph_report_tracked: false,
        };
      }
      if (!IS_TAURI) return null;
      try {
        return await invoke<MemoryGitHookStatus>("get_pre_commit_hook_status_cmd", {
          projectPath,
        });
      } catch {
        return null;
      }
    },
    []
  );

  const handleTogglePreCommitHook = useCallback(
    async (projectPath: string, currentlyInstalled: boolean): Promise<MemoryGitHookStatus | null> => {
      if (!projectPath) return null;
      if (IS_DEMO) {
        showToast(currentlyInstalled ? "已卸载 pre-commit 提交门禁钩子" : "已安装 pre-commit 提交门禁钩子");
        return {
          project_path: projectPath,
          is_git_repo: true,
          hook_path: `${projectPath}/.git/hooks/pre-commit`,
          installed: !currentlyInstalled,
          has_other_hooks: false,
          cli_bin: "/usr/local/bin/cage",
          graph_report_tracked: false,
        };
      }
      if (!IS_TAURI) return null;
      try {
        const res = currentlyInstalled
          ? await invoke<MemoryGitHookResult>("uninstall_pre_commit_hook_cmd", { projectPath })
          : await invoke<MemoryGitHookResult>("install_pre_commit_hook_cmd", {
              projectPath,
              failOnBrokenMemory: false,
              dryRun: false,
            });
        showToast(res.message);
        return await invoke<MemoryGitHookStatus>("get_pre_commit_hook_status_cmd", { projectPath });
      } catch (e) {
        showToast(`更新提交门禁钩子失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast]
  );

  const handleAnalyzeContextDiet = useCallback(
    async (projectPath: string, agent?: string | null): Promise<ContextDietReport | null> => {
      if (!projectPath || isGlobalMemoryPath(projectPath)) return null;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        const base = { ...mod.DEMO_CONTEXT_DIET, project_path: projectPath };
        if (agent && base.by_agent) {
          const matched = base.by_agent.find((a) => a.agent_id === agent);
          if (matched) {
            return {
              ...base,
              cold_start_tokens_total: matched.total_tokens,
              instruction_tokens: matched.instruction_tokens,
              mcp_schema_tokens: matched.mcp_schema_tokens,
              skills_tokens: matched.skills_tokens,
              context_budget_pct: matched.budget_pct,
              grade: matched.grade,
            };
          }
        }
        return base;
      }
      if (!IS_TAURI) return null;
      try {
        return await invoke<ContextDietReport>("analyze_context_diet_cmd", {
          projectPath,
          agent: agent ?? null,
        });
      } catch (e) {
        showToast(`上下文瘦身分析失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast]
  );

  const handleApplyClaudeIgnoreDiet = useCallback(
    async (projectPath: string, patterns: string[]): Promise<ClaudeIgnoreApplyResult | null> => {
      if (!projectPath || patterns.length === 0) return null;
      if (IS_DEMO) {
        showToast(`已写入 ${patterns.length} 条规则至 .claudeignore`);
        return {
          file_path: `${projectPath}/.claudeignore`,
          dry_run: false,
          added_patterns: patterns,
          skipped_patterns: [],
        };
      }
      if (!IS_TAURI) return null;
      try {
        const res = await invoke<ClaudeIgnoreApplyResult>("apply_claudeignore_diet_cmd", {
          projectPath,
          patterns,
          dryRun: false,
        });
        showToast(`已写入 ${res.added_patterns.length} 条忽略规则至 .claudeignore`);
        return res;
      } catch (e) {
        showToast(`写入 .claudeignore 失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast]
  );

  const handleInspectRepoPolicy = useCallback(
    async (projectPath: string): Promise<RepoPolicyReport | null> => {
      if (!projectPath || isGlobalMemoryPath(projectPath)) return null;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        return { ...mod.DEMO_REPO_POLICY, project_path: projectPath };
      }
      if (!IS_TAURI) return null;
      try {
        return await invoke<RepoPolicyReport>("inspect_repo_policy_cmd", { projectPath });
      } catch (e) {
        showToast(`检测仓级策略失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast]
  );

  const handleTrustRepoPolicy = useCallback(
    async (projectPath: string, force = false): Promise<RepoPolicyReport | null> => {
      if (!projectPath) return null;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        showToast("已信任当前仓库 .cage.toml 策略");
        return {
          ...mod.DEMO_REPO_POLICY,
          project_path: projectPath,
          trust_state: "trusted",
          trusted_at: new Date().toISOString(),
          ignored_relaxations: [],
        };
      }
      if (!IS_TAURI) return null;
      try {
        const res = await invoke<RepoPolicyReport>("trust_repo_policy_cmd", {
          projectPath,
          force,
        });
        showToast("已信任仓库 .cage.toml 策略");
        return res;
      } catch (e) {
        showToast(`信任策略失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast]
  );

  const handleInitRepoPolicy = useCallback(
    async (
      projectPath: string,
      preset: string,
      force = false,
      autoTrust = true
    ): Promise<RepoPolicyReport | null> => {
      if (!projectPath) return null;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        showToast(`已创建并信任 ${preset} 模板 .cage.toml`);
        return {
          ...mod.DEMO_REPO_POLICY,
          project_path: projectPath,
          exists: true,
          trust_state: autoTrust ? "trusted" : "untrusted",
          trusted_at: autoTrust ? new Date().toISOString() : null,
          ignored_relaxations: [],
        };
      }
      if (!IS_TAURI) return null;
      try {
        const res = await invoke<RepoPolicyReport>("init_repo_policy_cmd", {
          projectPath,
          preset,
          force,
          autoTrust,
        });
        showToast(`已创建 .cage.toml 仓级策略 · ${preset}`);
        return res;
      } catch (e) {
        showToast(`初始化仓级策略失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast]
  );

  const handleWriteRepoPolicy = useCallback(
    async (
      projectPath: string,
      spec: RepoPolicySpec,
      force = false,
      autoTrust = true
    ): Promise<RepoPolicyReport | null> => {
      if (!projectPath) return null;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        showToast("已写入自定义 .cage.toml 仓级策略");
        return {
          ...mod.DEMO_REPO_POLICY,
          project_path: projectPath,
          exists: true,
          trust_state: autoTrust ? "trusted" : "untrusted",
          raw_policy: spec,
          effective_policy: spec,
          ignored_relaxations: [],
        };
      }
      if (!IS_TAURI) return null;
      try {
        const res = await invoke<RepoPolicyReport>("write_repo_policy_cmd", {
          projectPath,
          spec,
          force,
          autoTrust,
        });
        showToast("已保存并生效 .cage.toml 仓级策略");
        return res;
      } catch (e) {
        showToast(`保存仓级策略失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast]
  );

  const handleRevokeRepoPolicy = useCallback(
    async (projectPath: string): Promise<RepoPolicyReport | null> => {
      if (!projectPath) return null;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        showToast("已撤销仓库 .cage.toml 信任");
        return { ...mod.DEMO_REPO_POLICY, project_path: projectPath, trust_state: "untrusted" };
      }
      if (!IS_TAURI) return null;
      try {
        const res = await invoke<RepoPolicyReport>("revoke_repo_policy_cmd", { projectPath });
        showToast("已撤销仓库策略信任");
        return res;
      } catch (e) {
        showToast(`撤销策略信任失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast]
  );

  return {
    handleCheckRepoPolicy,
    handleScanStagedSecrets,
    handleRunPreCommitGate,
    handleGetPreCommitHookStatus,
    handleTogglePreCommitHook,
    handleAnalyzeContextDiet,
    handleApplyClaudeIgnoreDiet,
    handleInspectRepoPolicy,
    handleTrustRepoPolicy,
    handleInitRepoPolicy,
    handleWriteRepoPolicy,
    handleRevokeRepoPolicy,
  };
}
