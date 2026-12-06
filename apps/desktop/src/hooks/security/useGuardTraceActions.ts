import { useCallback, useRef } from "react";
import { invoke } from "@tauri-apps/api/core";
import { loadDemoData } from "../../demoLoader";
import { IS_DEMO, IS_TAURI, isGlobalMemoryPath, findOpenAiGenericSecret } from "../../lib/demoDlp";
import type {
  CageConfig,
  DoctorReport,
  GuardRuleInfo,
  GuardVerdict,
  HookInstallResult,
  RepoTrustReport,
  ScrubLocalSettingsResult,
  ToolTraceReport,
} from "../../types";
import type { SecurityActionsDeps } from "../useSecurityActions";

export function useGuardTraceActions(deps: SecurityActionsDeps) {
  const {
    status,
    selectedProjectPath,
    traceHoursRef,
    traceSeqRef,
    flushPendingConfigSave,
    setStatus,
    setGuardVerdict,
    setDoctorReport,
    setRunningDoctor,
    setToolTrace,
    setLoadingToolTrace,
    setLoopAlerts,
    refresh,
    showToast,
  } = deps;
  const manualTraceSeqRef = useRef(0);
  const checkCmdSeqRef = useRef(0);
  const doctorSeqRef = useRef(0);

  const handleCheckCommand = useCallback(
    async (command: string) => {
      const seq = ++checkCmdSeqRef.current;
      if (IS_DEMO) {
        const maskToken = (raw: string) =>
          raw.length <= 8 ? "••••" : `${raw.slice(0, 4)}••••${raw.slice(-4)}`;
        const keyMatch = command.match(
          /(?:^|[^A-Za-z0-9])(sk-(?:ant|proj|svcacct|or-v\d+)-[A-Za-z0-9_-]{6,}|gh[pous]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{16,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,}|xox[bpas]-[0-9A-Za-z-]{10,}|(?:sk|rk)_live_[0-9A-Za-z]{16,}|(?:AKIA|ASIA)[0-9A-Z]{12,})\b/
        );
        const genericSk = keyMatch ? keyMatch[1] : findOpenAiGenericSecret(command);
        if (genericSk) {
          setGuardVerdict({
            decision: "block",
            rule_id: "CAGE-010",
            reason: "检测到 AI 或云服务密钥，已触发密钥防泄露阻断。",
            matched_excerpt: maskToken(genericSk),
          });
          return;
        }
        if (
          /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(command) || // cage-allow-secret
          /(?:^|[^A-Za-z0-9])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}/.test(command)
        ) {
          setGuardVerdict({
            decision: "block",
            rule_id: "CAGE-011",
            reason: "检测到私钥块或完整令牌，已触发密钥防泄露阻断。",
            matched_excerpt: "-----BEGIN … PRIVATE KEY-----", // cage-allow-secret
          });
          return;
        }
        const dbUriMatch = command.match(
          /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/[^:\s/@"']+:([^@\s"']{4,})@/i
        );
        if (dbUriMatch) {
          setGuardVerdict({
            decision: "block",
            rule_id: "CAGE-012",
            reason: "检测到含明文密码的数据库连接串，已触发密钥防泄露阻断。",
            matched_excerpt: maskToken(dbUriMatch[1]),
          });
          return;
        }
        const envPwdMatch = command.match(
          /\b(?:PGPASSWORD|MYSQL_PWD|DB_PASSWORD)\s*=\s*["']?([^\s"';,}{)\]&()\\$]{6,})["']?/i
        );
        if (envPwdMatch) {
          setGuardVerdict({
            decision: "block",
            rule_id: "CAGE-012",
            reason: "检测到环境变量明文密码赋值，已触发密钥防泄露阻断。",
            matched_excerpt: maskToken(envPwdMatch[1]),
          });
          return;
        }
        const bearerMatch = command.match(/(Authorization:\s*Bearer\s+|(?:api_key|token|secret)\s*=\s*)([^\s'"]{6,})/i);
        if (bearerMatch) {
          setGuardVerdict({
            decision: "block",
            rule_id: "CAGE-012",
            reason: "检测到内联凭据赋值，已触发密钥防泄露阻断。",
            matched_excerpt: `${bearerMatch[1]}${maskToken(bearerMatch[2])}`,
          });
          return;
        }
        const customMatch = (status?.guard_rules ?? []).find((r) => {
          if (!r.is_custom || r.current_mode === "off") return false;
          try {
            return new RegExp(r.pattern, "i").test(command);
          } catch {
            return command.includes(r.pattern);
          }
        });
        if (customMatch) {
          setGuardVerdict({
            decision: customMatch.current_mode === "warn" ? "warn" : "block",
            rule_id: customMatch.id,
            reason: customMatch.description || `命中自定义规则「${customMatch.name}」`,
            matched_excerpt: command.slice(0, 80),
          });
          return;
        }
        const danger = /(rm\s+-rf|DROP\s+DATABASE|DROP\s+TABLE|volume\s+delete|curl.*\|\s*(sh|bash)|curl.*@\.env|git\s+push.*--force|chmod\s+777)/i.test(command);
        setGuardVerdict({
          decision: danger ? "block" : "allow",
          rule_id: danger ? "CAGE-001" : null,
          reason: danger ? "命中高危破坏性命令护栏，已强制阻止执行。" : "未命中高危拦截规则，可安全放行。",
          matched_excerpt: danger ? command : null,
        });
        return;
      }
      try {
        const v = await invoke<GuardVerdict>("check_guard_command", { command });
        if (checkCmdSeqRef.current === seq) {
          setGuardVerdict(v);
        }
      } catch (e) {
        if (checkCmdSeqRef.current === seq) {
          showToast(`模拟检测失败：${String(e)}`, "err");
        }
      }
    },
    [showToast, status?.guard_rules]
  );

  const handleInstallAgentHook = useCallback(
    async (agentId: string, dryRun: boolean) => {
      if (IS_DEMO) {
        setStatus((prev) =>
          prev
            ? {
                ...prev,
                guard_installed: true,
                agent_hooks: prev.agent_hooks.map((h) =>
                  h.agent_id === agentId ? { ...h, installed: true } : h
                ),
              }
            : prev
        );
        showToast(`已为 ${agentId} 接入主动护栏`);
        return;
      }
      try {
        const res = await invoke<HookInstallResult>("install_hook_for_agent", { agentId, dryRun });
        showToast(res.message);
        if (!dryRun) await refresh(true);
      } catch (e) {
        showToast(`接入护栏失败：${String(e)}`, "err");
      }
    },
    [refresh, showToast]
  );

  const handleUninstallAgentHook = useCallback(
    async (agentId: string, dryRun: boolean) => {
      if (IS_DEMO) {
        setStatus((prev) =>
          prev
            ? {
                ...prev,
                agent_hooks: prev.agent_hooks.map((h) =>
                  h.agent_id === agentId ? { ...h, installed: false } : h
                ),
              }
            : prev
        );
        showToast(`已从 ${agentId} 移除护栏钩子`);
        return;
      }
      try {
        const res = await invoke<HookInstallResult>("uninstall_hook_for_agent", { agentId, dryRun });
        showToast(res.message);
        if (!dryRun) await refresh(true);
      } catch (e) {
        showToast(`卸载护栏失败：${String(e)}`, "err");
      }
    },
    [refresh, showToast]
  );

  const handleSetRuleMode = useCallback(
    async (ruleId: string, mode: string) => {
      if (IS_DEMO) {
        setStatus((prev) =>
          prev
            ? {
                ...prev,
                guard_rules: prev.guard_rules.map((r) =>
                  r.id === ruleId ? { ...r, current_mode: mode } : r
                ),
              }
            : prev
        );
        showToast(`已更新规则 ${ruleId} 策略`);
        return;
      }
      await flushPendingConfigSave();
      try {
        const rules = await invoke<GuardRuleInfo[]>("update_guard_rule_mode", { ruleId, mode });
        const freshCfg = await invoke<CageConfig>("get_config").catch(() => null);
        setStatus((prev) =>
          prev ? { ...prev, guard_rules: rules, ...(freshCfg ? { config: freshCfg } : {}) } : prev
        );
        showToast(`已更新规则 ${ruleId} 为「${mode === "block" ? "拦截" : mode === "warn" ? "告警" : "关闭"}」`);
      } catch (e) {
        showToast(`更新规则失败：${String(e)}`, "err");
      }
    },
    [flushPendingConfigSave, showToast]
  );

  const handleAddCustomRule = useCallback(
    async (name: string, pattern: string, decision: string, reason: string): Promise<boolean> => {
      if (IS_DEMO) {
        const nextRule: GuardRuleInfo = {
          id: `CUSTOM-${Date.now().toString(36).toUpperCase()}`,
          name: name.trim() || pattern.trim(),
          description: reason.trim() || "自定义拦截规则",
          pattern: pattern.trim(),
          default_mode: decision,
          current_mode: decision,
          is_custom: true,
        };
        setStatus((prev) =>
          prev ? { ...prev, guard_rules: [...prev.guard_rules, nextRule] } : prev
        );
        showToast(`已添加自定义规则「${nextRule.name}」`);
        return true;
      }
      await flushPendingConfigSave();
      try {
        const rules = await invoke<GuardRuleInfo[]>("create_custom_guard_rule", {
          name,
          pattern,
          decision,
          reason,
        });
        const freshCfg = await invoke<CageConfig>("get_config").catch(() => null);
        setStatus((prev) =>
          prev ? { ...prev, guard_rules: rules, ...(freshCfg ? { config: freshCfg } : {}) } : prev
        );
        showToast(`已添加自定义规则「${name}」`);
        return true;
      } catch (e) {
        showToast(`添加规则失败：${String(e)}`, "err");
        return false;
      }
    },
    [flushPendingConfigSave, showToast]
  );

  const handleDeleteCustomRule = useCallback(
    async (ruleId: string) => {
      if (IS_DEMO) {
        setStatus((prev) =>
          prev
            ? { ...prev, guard_rules: prev.guard_rules.filter((r) => r.id !== ruleId) }
            : prev
        );
        showToast(`已删除规则 ${ruleId}`);
        return;
      }
      await flushPendingConfigSave();
      try {
        const rules = await invoke<GuardRuleInfo[]>("remove_custom_guard_rule", { ruleId });
        const freshCfg = await invoke<CageConfig>("get_config").catch(() => null);
        setStatus((prev) =>
          prev ? { ...prev, guard_rules: rules, ...(freshCfg ? { config: freshCfg } : {}) } : prev
        );
        showToast(`已删除自定义规则 ${ruleId}`);
      } catch (e) {
        showToast(`删除规则失败：${String(e)}`, "err");
      }
    },
    [flushPendingConfigSave, showToast]
  );

  const handleAutoFix = useCallback(
    async (id: string, target: string) => {
      if (IS_DEMO) {
        setStatus((prev) => {
          if (!prev) return prev;
          const remaining = prev.audit.findings.filter(
            (f) => !(f.id === id && f.target === target)
          );
          const nextScore = Math.min(100, prev.audit.score + (remaining.length < prev.audit.findings.length ? 4 : 0));
          const nextGrade =
            nextScore >= 90 ? "A" : nextScore >= 80 ? "B" : nextScore >= 70 ? "C" : "D";
          return {
            ...prev,
            audit: {
              ...prev.audit,
              findings: remaining,
              score: nextScore,
              grade: nextGrade,
            },
          };
        });
        showToast(`已一键修复 ${id}`);
        return;
      }
      try {
        const msg = await invoke<string>("auto_fix_audit_finding", { id, target });
        showToast(msg);
        await refresh(true);
      } catch (e) {
        showToast(`修复失败：${String(e)}`, "err");
      }
    },
    [refresh, showToast]
  );

  const handleAuditRepoTrust = useCallback(async (): Promise<RepoTrustReport | null> => {
    if (!selectedProjectPath || isGlobalMemoryPath(selectedProjectPath)) return null;
    if (IS_DEMO) {
      const mod = await loadDemoData();
      return mod.DEMO_REPO_TRUST;
    }
    try {
      return await invoke<RepoTrustReport>("audit_repo_trust_cmd", {
        projectPath: selectedProjectPath,
      });
    } catch (e) {
      showToast(`仓库信任体检失败：${String(e)}`, "err");
      return null;
    }
  }, [selectedProjectPath, showToast]);

  const handleScrubLocalSettings = useCallback(async (): Promise<boolean> => {
    if (!selectedProjectPath || isGlobalMemoryPath(selectedProjectPath)) return false;
    if (IS_DEMO) {
      showToast("已清洗 settings.local.json 中 1 条含密白名单并备份原文件");
      return true;
    }
    try {
      const res = await invoke<ScrubLocalSettingsResult>("scrub_repo_local_settings_cmd", {
        projectPath: selectedProjectPath,
        dryRun: false,
      });
      showToast(res.message);
      return true;
    } catch (e) {
      showToast(`清洗本地权限失败：${String(e)}`, "err");
      return false;
    }
  }, [selectedProjectPath, showToast]);

  const handleAuditRepoTrustPath = useCallback(
    async (projectPath: string): Promise<RepoTrustReport | null> => {
      if (!projectPath || isGlobalMemoryPath(projectPath)) return null;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        return { ...mod.DEMO_REPO_TRUST, project_path: projectPath };
      }
      if (!IS_TAURI) return null;
      try {
        return await invoke<RepoTrustReport>("audit_repo_trust_cmd", { projectPath });
      } catch {
        return null;
      }
    },
    []
  );

  const handleResetToolTraceLoop = useCallback(
    async (cwd?: string) => {
      if (IS_DEMO) {
        setLoopAlerts([]);
        setToolTrace((prev) => (prev ? { ...prev, loop_alerts: [] } : prev));
        showToast("已解除死循环熔断");
        return;
      }
      if (!IS_TAURI) return;
      try {
        await invoke<boolean>("reset_tool_trace_loop_cmd", { cwd: cwd ?? null });
        setLoopAlerts([]);
        const seq = ++traceSeqRef.current;
        const rep = await invoke<ToolTraceReport>("get_tool_trace_cmd", {
          hours: traceHoursRef.current,
          limit: 40,
        });
        if (traceSeqRef.current === seq) {
          setToolTrace(rep);
          setLoopAlerts(rep.loop_alerts ?? []);
        }
        showToast("已解除死循环熔断");
      } catch (e) {
        showToast(`解除熔断失败：${String(e)}`, "err");
      }
    },
    [showToast, traceHoursRef, traceSeqRef]
  );

  const handleRunDoctor = useCallback(
    async (fix: boolean) => {
      if (IS_DEMO) {
        const mod = await loadDemoData();
        setDoctorReport(
          fix
            ? {
                ...mod.DEMO_DOCTOR_REPORT,
                score: 100,
                healthy_count: mod.DEMO_DOCTOR_REPORT.checks.length,
                warn_count: 0,
                fail_count: 0,
                fixed_count: 1,
                checks: mod.DEMO_DOCTOR_REPORT.checks.map((c) => ({
                  ...c,
                  status: "ok",
                  fixable: false,
                  fix_applied: c.status !== "ok",
                })),
              }
            : mod.DEMO_DOCTOR_REPORT
        );
        showToast(fix ? "环境体检自动修复已完成" : "环境体检已完成");
        return;
      }
      if (!IS_TAURI) return;
      const seq = ++doctorSeqRef.current;
      setRunningDoctor(true);
      try {
        const rep = await invoke<DoctorReport>("run_doctor_cmd", { fix });
        if (doctorSeqRef.current !== seq) return;
        setDoctorReport(rep);
        showToast(
          fix && rep.fixed_count > 0
            ? `已自动修复 ${rep.fixed_count} 项 · 当前 ${rep.score} 分`
            : `环境体检 ${rep.score} 分 · ${rep.healthy_count}/${rep.checks.length} 正常`
        );
        if (fix) {
          await refresh(true, false);
          if (doctorSeqRef.current !== seq) return;
          if (rep.fixed_count > 0) {
            const appliedIds = new Set(
              rep.checks.filter((c) => c.fix_applied).map((c) => c.id)
            );
            setDoctorReport((prev) =>
              prev
                ? {
                    ...prev,
                    fixed_count: Math.max(prev.fixed_count, rep.fixed_count),
                    checks: prev.checks.map((c) =>
                      appliedIds.has(c.id) ? { ...c, fix_applied: true } : c
                    ),
                  }
                : rep
            );
          }
        }
      } catch (e) {
        if (doctorSeqRef.current === seq) {
          showToast(`环境体检失败：${String(e)}`, "err");
        }
      } finally {
        if (doctorSeqRef.current === seq) {
          setRunningDoctor(false);
        }
      }
    },
    [refresh, showToast]
  );

  const handleRefreshToolTrace = useCallback(
    async (hours = 24) => {
      traceHoursRef.current = hours;
      const seq = ++traceSeqRef.current;
      const loadSeq = ++manualTraceSeqRef.current;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        if (traceSeqRef.current !== seq) return;
        setToolTrace({ ...mod.DEMO_TOOL_TRACE, hours_window: hours });
        showToast("工具调用追踪已刷新");
        return;
      }
      if (!IS_TAURI) return;
      setLoadingToolTrace(true);
      try {
        const rep = await invoke<ToolTraceReport>("get_tool_trace_cmd", { hours, limit: 40 });
        if (traceSeqRef.current !== seq) return;
        setToolTrace(rep);
        setLoopAlerts(rep.loop_alerts ?? []);
      } catch (e) {
        if (traceSeqRef.current === seq) {
          showToast(`读取工具追踪失败：${String(e)}`, "err");
        }
      } finally {
        if (manualTraceSeqRef.current === loadSeq) {
          setLoadingToolTrace(false);
        }
      }
    },
    [showToast, traceHoursRef, traceSeqRef]
  );

  return {
    handleCheckCommand,
    handleInstallAgentHook,
    handleUninstallAgentHook,
    handleSetRuleMode,
    handleAddCustomRule,
    handleDeleteCustomRule,
    handleAutoFix,
    handleAuditRepoTrust,
    handleScrubLocalSettings,
    handleAuditRepoTrustPath,
    handleResetToolTraceLoop,
    handleRunDoctor,
    handleRefreshToolTrace,
  };
}
