import type { PaletteAction } from "../components/CommandPalette";
import type { ViewId } from "./viewRegistry";
import type {
  AppUpdateInfo,
  LiveAgentSession,
  LiveSessionsReport,
  SandboxEnvPolicy,
  SandboxProfile,
  StatusSnapshot,
} from "../types";
import { fmtBytes } from "../utils";
import type { GuardTab } from "../views/GuardCleanerView";
import type { McpSubTab } from "../views/McpSkillsView";
import type { MemorySubTab } from "../views/MemoryView";
import type { RuntimeTab } from "../views/RuntimeView";
import type { SettingsTab, ThemeMode } from "../views/SettingsView";

export interface CommandPaletteBuilderDeps {
  status: StatusSnapshot | null;
  liveSessions: LiveSessionsReport | null;
  orphansCount: number;
  updateInfo: AppUpdateInfo | null;
  effectiveTheme: "dark" | "light";
  setView: (v: ViewId) => void;
  setGuardTab: (t: GuardTab) => void;
  setSettingsTab: (t: SettingsTab) => void;
  setMcpSubTab: (t: McpSubTab) => void;
  setRuntimeSubTab: (t: RuntimeTab) => void;
  setMemoryRequestedSubTab: (t: MemorySubTab | null) => void;
  setSelectedProjectPath: (p: string) => void;
  setTheme: (t: ThemeMode) => void;
  refresh: (silent?: boolean) => void;
  handleProbeMcpServers: () => void;
  handleScanSkillsSecurity: () => void;
  handleRunDoctor: (fix: boolean) => void;
  handleRefreshToolTrace: (hours?: number) => void;
  handleExportWeeklyReport: (format: "markdown" | "html") => void;
  handleCheckUpdate: (silent?: boolean) => void;
  handleFocusSession: (s: LiveAgentSession) => void;
  handleOpenUrl: (port: number) => void;
  handleLaunchSandboxTerminal: (
    profile: SandboxProfile,
    workspace: string,
    agent: string,
    envPolicy?: SandboxEnvPolicy,
    allowWrite?: string[],
    terminal?: string,
    passEnv?: string[],
    checkpoint?: boolean
  ) => Promise<void>;
}

export function buildCommandPaletteItems(deps: CommandPaletteBuilderDeps): PaletteAction[] {
  const {
    status,
    liveSessions,
    orphansCount,
    updateInfo,
    effectiveTheme,
    setView,
    setGuardTab,
    setSettingsTab,
    setMcpSubTab,
    setRuntimeSubTab,
    setMemoryRequestedSubTab,
    setSelectedProjectPath,
    setTheme,
    refresh,
    handleProbeMcpServers,
    handleScanSkillsSecurity,
    handleRunDoctor,
    handleRefreshToolTrace,
    handleExportWeeklyReport,
    handleCheckUpdate,
    handleFocusSession,
    handleOpenUrl,
    handleLaunchSandboxTerminal,
  } = deps;

  const items: PaletteAction[] = [
    { id: "nav-overview", label: "前往总览", meta: "⌘1", keywords: "overview home sessions", run: () => setView("overview") },
    { id: "nav-memory", label: "前往项目记忆", meta: "⌘2", keywords: "memory graph diff harvest trust", run: () => setView("memory") },
    { id: "nav-runtime", label: "前往运行时", meta: "⌘3", keywords: "runtime ports docker orphans", run: () => setView("runtime") },
    { id: "nav-billing", label: "前往 AI 账单", meta: "⌘4", keywords: "billing cost quota cache waste report", run: () => setView("billing") },
    { id: "nav-mcp", label: "前往 Agent 与 MCP", meta: "⌘5", keywords: "agent mcp skills scan pin", run: () => setView("mcp") },
    { id: "nav-guard", label: "前往护栏与清理", meta: "⌘6", keywords: "guard sandbox seatbelt cleaner audit", run: () => setView("guard") },
    { id: "nav-settings", label: "前往设置", meta: "⌘,", keywords: "settings config budget pricing", run: () => setView("settings") },
    {
      id: "nav-audit",
      label: "前往安全体检",
      meta: "安全",
      keywords: "audit security env credentials",
      run: () => {
        setGuardTab("audit");
        setView("guard");
      },
    },
    {
      id: "nav-llm-hub",
      label: "管理 LLM 模型服务",
      meta: "LLM",
      keywords: "llm model provider import",
      run: () => {
        setSettingsTab("llm");
        setView("settings");
      },
    },
    {
      id: "act-probe-mcp",
      label: "立即探测全部 MCP 安全与 Token 税",
      meta: "MCP",
      keywords: "mcp probe scan pin security token",
      run: () => {
        setMcpSubTab("mcp");
        setView("mcp");
        handleProbeMcpServers();
      },
    },
    {
      id: "act-mcp-gateway",
      label: "打开 MCP 按需代理网关",
      meta: "网关",
      keywords: "mcp gateway lazy proxy token savings",
      run: () => {
        setMcpSubTab("gateway");
        setView("mcp");
      },
    },
    {
      id: "act-scan-skills",
      label: "扫描本地 Skills 供应链投毒风险",
      meta: "Skills",
      keywords: "skills scan security poisoning audit",
      run: () => {
        setMcpSubTab("skills");
        setView("mcp");
        handleScanSkillsSecurity();
      },
    },
    {
      id: "act-worktrees",
      label: "打开多 Worktree 冲突雷达",
      meta: "Worktree",
      keywords: "worktree git collision radar parallel",
      run: () => {
        setRuntimeSubTab("worktrees");
        setView("runtime");
      },
    },
    {
      id: "act-sessions",
      label: "检索与回放跨 Agent 历史会话",
      meta: "会话",
      keywords: "sessions transcript search replay export",
      run: () => {
        setRuntimeSubTab("sessions");
        setView("runtime");
      },
    },
    {
      id: "act-git-gate",
      label: "前往 Git 提交门禁与沙箱",
      meta: "门禁",
      keywords: "git pre-commit gate secrets sandbox",
      run: () => {
        setGuardTab("guard");
        setView("guard");
      },
    },
    {
      id: "act-doctor",
      label: "运行系统环境体检",
      meta: "体检",
      keywords: "doctor health setup hooks sandbox cli",
      run: () => {
        setView("overview");
        handleRunDoctor(false);
      },
    },
    {
      id: "act-tool-trace",
      label: "打开工具调用追踪与循环熔断",
      meta: "追踪",
      keywords: "trace loop breaker mcp tool latency",
      run: () => {
        setGuardTab("trace");
        setView("guard");
        handleRefreshToolTrace(24);
      },
    },
    {
      id: "act-checkpoints",
      label: "打开跨 Agent 影子快照与回滚",
      meta: "快照",
      keywords: "checkpoint snapshot rollback undo git",
      run: () => {
        setRuntimeSubTab("checkpoints");
        setView("runtime");
      },
    },
    {
      id: "act-context-diet",
      label: "分析工作区上下文瘦身与仓级策略",
      meta: "瘦身",
      keywords: "diet context token tax claudeignore policy cage.toml",
      run: () => {
        setMemoryRequestedSubTab("sources");
        setView("memory");
      },
    },
    {
      id: "act-weekly-md",
      label: "导出安全与成本周报 · Markdown",
      meta: "周报",
      keywords: "weekly report export markdown md",
      run: () => handleExportWeeklyReport("markdown"),
    },
    {
      id: "act-weekly-html",
      label: "导出安全与成本周报 · HTML",
      meta: "周报",
      keywords: "weekly report export html",
      run: () => handleExportWeeklyReport("html"),
    },
    {
      id: "toggle-theme",
      label: effectiveTheme === "dark" ? "切换至浅色主题" : "切换至深色主题",
      meta: "外观",
      keywords: "theme dark light",
      run: () => setTheme(effectiveTheme === "dark" ? "light" : "dark"),
    },
    { id: "refresh-now", label: "立即刷新全部本地状态", meta: "⌘R", keywords: "refresh reload", run: () => refresh(false) },
    {
      id: "check-update",
      label: updateInfo?.has_update
        ? `更新 Cage 至 v${updateInfo.latest_version}`
        : "检查 Cage 应用更新",
      meta: "更新",
      keywords: "update version release",
      run: () => {
        setSettingsTab("general");
        setView("settings");
        handleCheckUpdate(false);
      },
    },
  ];

  if (liveSessions?.sessions.length) {
    liveSessions.sessions.slice(0, 4).forEach((s) => {
      items.push({
        id: `focus-sess-${s.id}`,
        label: `聚焦会话 · ${s.agent_name} · ${s.project_name}`,
        meta: `${s.context_pct}%`,
        keywords: `session focus ${s.agent_name} ${s.project_name}`,
        run: () => handleFocusSession(s),
      });
    });
  }

  if (orphansCount > 0) {
    items.push({
      id: "clean-orphans-now",
      label: `查看孤儿进程 · ${orphansCount} 个`,
      meta: "运行时",
      keywords: "orphan cleanup kill process",
      run: () => {
        setRuntimeSubTab("ai");
        setView("runtime");
      },
    });
  }

  if (status) {
    status.memory_overview.projects.slice(0, 5).forEach((p) => {
      items.push({
        id: `mem-proj-${p.id}`,
        label: `打开「${p.name}」项目记忆`,
        meta: `${p.trust_score}分`,
        keywords: `memory project ${p.name}`,
        run: () => {
          setSelectedProjectPath(p.path);
          setView("memory");
        },
      });
    });

    status.ports
      .filter((p) => p.is_dev)
      .slice(0, 5)
      .forEach((p) => {
        items.push({
          id: `open-port-${p.port}`,
          label: `打开 :${p.port} · ${p.framework}`,
          meta: p.git_repo ?? p.process_name,
          keywords: `port localhost ${p.port} ${p.framework}`,
          run: () => handleOpenUrl(p.port),
        });
      });

    if (status.cleaner.safe_reclaimable_bytes > 0) {
      items.push({
        id: "goto-cleaner",
        label: `清理本地缓存 · 可释放 ${fmtBytes(status.cleaner.safe_reclaimable_bytes)}`,
        meta: "空间清理",
        keywords: "clean cache disk space",
        run: () => {
          setGuardTab("cleaner");
          setView("guard");
        },
      });
    }

    (status.config.launch_presets ?? []).slice(0, 6).forEach((preset) => {
      items.push({
        id: `launch-preset-${preset.name}`,
        label: `启动沙箱预设 · ${preset.name}`,
        meta: `${preset.agent} · ${preset.sandbox_profile}`,
        keywords: `launch preset sandbox terminal ${preset.name} ${preset.agent} ${preset.sandbox_profile}`,
        run: () => {
          const ws =
            liveSessions?.sessions.find((s) => s.project_path && s.project_path !== "unknown")
              ?.project_path ??
            status.memory_overview.projects.find((p) => !p.is_global && p.path)?.path ??
            "~";
          const prof = (["workspace", "strict", "offline", "review"].includes(preset.sandbox_profile)
            ? preset.sandbox_profile
            : "strict") as SandboxProfile;
          const envPol: SandboxEnvPolicy = preset.env_policy === "inherit" ? "inherit" : "scrub";
          const shouldCheckpoint =
            (status.config.auto_checkpoint_mode ?? "risky") !== "off" && prof !== "review";
          void handleLaunchSandboxTerminal(
            prof,
            ws,
            preset.agent || "claude",
            envPol,
            prof === "review" ? [] : (preset.allow_write ?? []),
            preset.terminal_id || status.config.preferred_terminal || "auto",
            preset.pass_env ?? [],
            shouldCheckpoint
          );
        },
      });
    });
  }

  return items;
}
