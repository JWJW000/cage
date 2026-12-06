import {
  Activity,
  ArrowUpCircle,
  Blocks,
  Brain,
  Cpu,
  Moon,
  RefreshCw,
  Search,
  Settings,
  Shield,
  Sun,
  Wallet,
} from "lucide-react";
import { VIEW_TITLES, type ViewId } from "../lib/viewRegistry";
import type { AppUpdateInfo, LicenseState, StatusSnapshot } from "../types";
import { fmtMoney } from "../utils";
import type { ThemeMode } from "../views/SettingsView";

interface AppSidebarProps {
  view: ViewId;
  onSelectView: (view: ViewId) => void;
  status: StatusSnapshot | null;
  license: LicenseState | null;
  updateInfo: AppUpdateInfo | null;
  currentVersion: string;
  overviewAttentionCount: number;
  memoryDriftCount: number;
  hasGuardAlert: boolean;
  onOpenPalette: () => void;
  onOpenUpdates: () => void;
}

export function AppSidebar({
  view,
  onSelectView,
  status,
  license,
  updateInfo,
  currentVersion,
  overviewAttentionCount,
  memoryDriftCount,
  hasGuardAlert,
  onOpenPalette,
  onOpenUpdates,
}: AppSidebarProps) {
  return (
    <aside className="sidebar">
      <div className="traffic-drag-zone" data-tauri-drag-region />

      <div className="brand-row" data-tauri-drag-region>
        <div className="brand-left">
          <div className="brand-icon">
            <Shield size={13} strokeWidth={2.4} />
          </div>
          <span className="brand-name">Cage</span>
        </div>
        {license?.active ? (
          <span className="tag emerald" style={{ fontSize: 10 }}>专业版</span>
        ) : (
          <span className="muted mono" style={{ fontSize: 10.5 }}>v{currentVersion}</span>
        )}
      </div>

      <nav className="nav">
        <button
          className={`nav-item ${view === "overview" ? "active" : ""}`}
          onClick={() => onSelectView("overview")}
        >
          <span className="nav-item-left">
            <Activity size={14} />
            <span>总览</span>
          </span>
          {overviewAttentionCount > 0 ? (
            <span className="nav-badge" style={{ color: "var(--amber)" }}>
              ⚠{overviewAttentionCount}
            </span>
          ) : (
            status && <span className="nav-badge">{status.audit.score}分</span>
          )}
        </button>

        <button
          className={`nav-item ${view === "memory" ? "active" : ""}`}
          onClick={() => onSelectView("memory")}
        >
          <span className="nav-item-left">
            <Brain size={14} />
            <span>项目记忆</span>
          </span>
          {memoryDriftCount > 0 ? (
            <span className="nav-badge" style={{ color: "var(--coral)" }}>
              ⚠{memoryDriftCount}
            </span>
          ) : (
            status && <span className="nav-badge">{status.memory_overview.total_projects}</span>
          )}
        </button>

        <button
          className={`nav-item ${view === "runtime" ? "active" : ""}`}
          onClick={() => onSelectView("runtime")}
        >
          <span className="nav-item-left">
            <Cpu size={14} />
            <span>运行时</span>
          </span>
          {status && <span className="nav-badge">{status.dev_port_count}p</span>}
        </button>

        <button
          className={`nav-item ${view === "billing" ? "active" : ""}`}
          onClick={() => onSelectView("billing")}
        >
          <span className="nav-item-left">
            <Wallet size={14} />
            <span>AI 账单</span>
          </span>
          {status && (
            <span className="nav-badge">
              {fmtMoney(status.today_cost_usd, status.config)}
            </span>
          )}
        </button>

        <button
          className={`nav-item ${view === "mcp" ? "active" : ""}`}
          onClick={() => onSelectView("mcp")}
        >
          <span className="nav-item-left">
            <Blocks size={14} />
            <span>Agent 与 MCP</span>
          </span>
          {status && <span className="nav-badge">{status.detected_agents.length}</span>}
        </button>

        <button
          className={`nav-item ${view === "guard" ? "active" : ""}`}
          onClick={() => onSelectView("guard")}
        >
          <span className="nav-item-left">
            <Shield size={14} />
            <span>护栏与清理</span>
          </span>
          {hasGuardAlert ? (
            <span className="nav-dot" />
          ) : (
            status && <span className="nav-badge">{status.guard_events.length}</span>
          )}
        </button>

        <div className="nav-sep" />

        <button
          className={`nav-item ${view === "settings" ? "active" : ""}`}
          onClick={() => onSelectView("settings")}
        >
          <span className="nav-item-left">
            <Settings size={14} />
            <span>设置与授权</span>
          </span>
        </button>
      </nav>

      <div className="sidebar-bottom">
        {updateInfo?.has_update && (
          <button
            className="btn sm"
            style={{
              width: "100%",
              justifyContent: "space-between",
              borderColor: "var(--accent-border)",
              background: "var(--accent-soft)",
              color: "var(--accent)",
            }}
            onClick={onOpenUpdates}
          >
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <ArrowUpCircle size={12} />
              <span>发现新版 v{updateInfo.latest_version}</span>
            </span>
            <span style={{ fontSize: 10.5 }}>更新</span>
          </button>
        )}
        <button className="cmd-trigger" onClick={onOpenPalette}>
          <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
            <Search size={12} />
            <span>快速命令</span>
          </span>
          <span className="kbd">⌘K</span>
        </button>
        <div className="sidebar-status-line">
          <span>系统负载</span>
          {status && (
            <span className="mono">
              {status.system.cpu_percent.toFixed(0)}% / {status.system.memory_percent.toFixed(0)}%
            </span>
          )}
        </div>
      </div>
    </aside>
  );
}

interface AppTopbarProps {
  view: ViewId;
  scrolled: boolean;
  effectiveTheme: "dark" | "light";
  refreshing: boolean;
  onThemeChange: (t: ThemeMode) => void;
  onRefresh: () => void;
}

export function AppTopbar({
  view,
  scrolled,
  effectiveTheme,
  refreshing,
  onThemeChange,
  onRefresh,
}: AppTopbarProps) {
  return (
    <header className={`topbar ${scrolled ? "scrolled" : ""}`} data-tauri-drag-region>
      <h1 className="topbar-title" data-tauri-drag-region>
        {VIEW_TITLES[view]}
      </h1>
      <div className="topbar-right">
        <button
          type="button"
          className="icon-btn"
          title={effectiveTheme === "dark" ? "切换浅色主题" : "切换深色主题"}
          aria-label={effectiveTheme === "dark" ? "切换浅色主题" : "切换深色主题"}
          onClick={() => onThemeChange(effectiveTheme === "dark" ? "light" : "dark")}
        >
          {effectiveTheme === "dark" ? <Sun size={14} /> : <Moon size={14} />}
        </button>
        <button className="btn sm" disabled={refreshing} onClick={onRefresh}>
          <RefreshCw size={12} className={refreshing ? "spin" : ""} />
          <span>{refreshing ? "刷新中" : "刷新"}</span>
        </button>
      </div>
    </header>
  );
}
