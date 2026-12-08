import { useState } from "react";
import { Download, FolderPlus, RefreshCw, Settings, Terminal, Trash2, X } from "lucide-react";
import { api, fmtShortPath } from "../api";
import { MacToggle } from "./ui/MacToggle";
import { SegmentedControl } from "./ui/SegmentedControl";
import { ESCAPE_PRIORITY, useEscapeLayer } from "./ui/escapeStack";
import type {
  AgentHookInfo,
  AppUpdateInfo,
  CageConfig,
  CodingAgentInfo,
  InstalledApp,
  ThemeMode,
} from "../types";

interface Props {
  open: boolean;
  config: CageConfig;
  agents: CodingAgentInfo[];
  terminals: InstalledApp[];
  hooks: AgentHookInfo[];
  autostartEnabled: boolean;
  theme: ThemeMode;
  onThemeChange: (mode: ThemeMode) => void;
  onClose: () => void;
  onConfigUpdated: () => Promise<void>;
  onToast: (msg: string, tone?: "ok" | "err") => void;
}

export function SettingsDrawer({
  open,
  config,
  agents,
  terminals,
  hooks,
  autostartEnabled,
  theme,
  onThemeChange,
  onClose,
  onConfigUpdated,
  onToast,
}: Props) {
  const [saving, setSaving] = useState(false);
  const [updateInfo, setUpdateInfo] = useState<AppUpdateInfo | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [repoDraft, setRepoDraft] = useState("");

  useEscapeLayer(open, ESCAPE_PRIORITY.DRAWER, onClose);

  if (!open) return null;

  const patchConfig = async (partial: Partial<CageConfig>) => {
    setSaving(true);
    try {
      await api.updateConfig({ ...config, ...partial });
      await onConfigUpdated();
    } catch (e) {
      onToast(String(e), "err");
    } finally {
      setSaving(false);
    }
  };

  const handleToggleHook = async (agentId: string, next: boolean) => {
    try {
      const res = await api.toggleAgentHook(agentId, next);
      onToast(res.message);
      await onConfigUpdated();
    } catch (e) {
      onToast(String(e), "err");
    }
  };

  const handlePickRepo = async () => {
    try {
      const picked = await api.pickDirectoryDialog();
      if (picked) {
        await api.pinRepo(picked);
        onToast("已添加仓库");
        await onConfigUpdated();
      }
    } catch (e) {
      onToast(String(e), "err");
    }
  };

  const handleAddRepoPath = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!repoDraft.trim()) return;
    try {
      await api.pinRepo(repoDraft.trim());
      setRepoDraft("");
      onToast("已添加仓库");
      await onConfigUpdated();
    } catch (err) {
      onToast(String(err), "err");
    }
  };

  const handleUnpin = async (path: string) => {
    try {
      await api.unpinRepo(path);
      await onConfigUpdated();
    } catch (e) {
      onToast(String(e), "err");
    }
  };

  const handleCheckUpdate = async () => {
    setCheckingUpdate(true);
    try {
      const info = await api.checkUpdate();
      setUpdateInfo(info);
      onToast(info.has_update ? `发现新版本 v${info.latest_version}` : `已是最新版本 v${info.current_version}`);
    } catch (e) {
      onToast(String(e), "err");
    } finally {
      setCheckingUpdate(false);
    }
  };

  return (
    <div className="drawer-backdrop" onMouseDown={onClose}>
      <div
        className="drawer-panel"
        role="dialog"
        aria-modal="true"
        aria-label="设置"
        onMouseDown={(e) => e.stopPropagation()}
      >
        <div className="drawer-head">
          <div className="drawer-title">
            <Settings size={16} />
            <span>设置</span>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="关闭">
            <X size={15} />
          </button>
        </div>

        <div className="drawer-body">
          <div className="group-caption">外观与默认行为</div>
          <div className="inset-group">
            <div className="list-row">
              <span>主题</span>
              <SegmentedControl
                value={theme}
                onChange={onThemeChange}
                options={[
                  { value: "dark", label: "深色" },
                  { value: "light", label: "浅色" },
                  { value: "system", label: "跟随系统" },
                ]}
              />
            </div>
            <div className="list-row">
              <span>默认终端</span>
              <select
                className="mac-select compact"
                disabled={saving}
                value={config.preferred_terminal}
                onChange={(e) => patchConfig({ preferred_terminal: e.target.value })}
              >
                <option value="auto">自动</option>
                {terminals.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              </select>
            </div>
            <div className="list-row">
              <span>默认 Agent</span>
              <select
                className="mac-select compact"
                disabled={saving}
                value={config.default_agent}
                onChange={(e) => patchConfig({ default_agent: e.target.value })}
              >
                {agents.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name}
                  </option>
                ))}
              </select>
            </div>
            <div className="list-row">
              <span>默认沙箱</span>
              <select
                className="mac-select compact"
                disabled={saving}
                value={config.default_sandbox_profile}
                onChange={(e) => patchConfig({ default_sandbox_profile: e.target.value })}
              >
                <option value="off">关闭</option>
                <option value="workspace">工作区</option>
                <option value="strict">严格</option>
                <option value="offline">离线</option>
                <option value="review">只读</option>
              </select>
            </div>
            <div className="list-row">
              <span>默认合入方式</span>
              <select
                className="mac-select compact"
                disabled={saving}
                value={config.default_land_strategy}
                onChange={(e) => patchConfig({ default_land_strategy: e.target.value })}
              >
                <option value="squash">压缩合并</option>
                <option value="merge">保留提交</option>
                <option value="ff-only">Fast-Forward</option>
              </select>
            </div>
          </div>

          <div className="group-caption">Agent 联动与审批</div>
          <div className="inset-group">
            {hooks.map((h) => (
              <div key={h.agent_id} className="list-row">
                <div className="col-stack">
                  <span>{h.agent_name}</span>
                  <span className="muted mono text-xs">{fmtShortPath(h.config_path)}</span>
                </div>
                <MacToggle
                  checked={h.installed}
                  onChange={(next) => handleToggleHook(h.agent_id, next)}
                  ariaLabel={h.agent_name}
                />
              </div>
            ))}
            <div className="list-row">
              <span>桌面交互审批</span>
              <MacToggle
                checked={config.interactive_approval}
                onChange={(v) => patchConfig({ interactive_approval: v })}
                ariaLabel="桌面交互审批"
              />
            </div>
            <div className="list-row">
              <span>提示音</span>
              <MacToggle
                checked={config.notify_sound}
                onChange={(v) => patchConfig({ notify_sound: v })}
                ariaLabel="提示音"
              />
            </div>
          </div>

          <div className="group-caption">固定仓库 · {config.pinned_repos.length}</div>
          <div className="inset-group">
            {config.pinned_repos.map((rp) => (
              <div key={rp} className="list-row">
                <span className="mono truncate" title={rp}>
                  {fmtShortPath(rp)}
                </span>
                <button
                  type="button"
                  className="icon-btn"
                  title="移除"
                  onClick={() => handleUnpin(rp)}
                >
                  <Trash2 size={13} />
                </button>
              </div>
            ))}
            <form className="list-row" onSubmit={handleAddRepoPath}>
              <input
                type="text"
                className="mac-input"
                style={{ flex: 1 }}
                placeholder="输入本地 Git 仓库路径"
                value={repoDraft}
                onChange={(e) => setRepoDraft(e.target.value)}
              />
              <button type="submit" className="btn sm">
                添加
              </button>
              <button type="button" className="btn sm ghost" onClick={handlePickRepo} title="浏览目录">
                <FolderPlus size={13} />
              </button>
            </form>
          </div>

          <div className="group-caption">系统</div>
          <div className="inset-group">
            <div className="list-row">
              <span>开机启动</span>
              <MacToggle
                checked={autostartEnabled}
                onChange={async (v) => {
                  try {
                    const msg = await api.updateAutostart(v);
                    onToast(msg);
                    await onConfigUpdated();
                  } catch (e) {
                    onToast(String(e), "err");
                  }
                }}
                ariaLabel="开机启动"
              />
            </div>
            <div className="list-row">
              <span>命令行工具</span>
              <button
                type="button"
                className="btn sm"
                onClick={async () => {
                  try {
                    const msg = await api.installCageCli();
                    onToast(msg);
                  } catch (e) {
                    onToast(String(e), "err");
                  }
                }}
              >
                <Terminal size={12} />
                安装 cage 命令
              </button>
            </div>
            <div className="list-row">
              <div className="col-stack">
                <span>版本更新</span>
                {updateInfo && (
                  <span className="muted mono text-xs">
                    v{updateInfo.current_version}
                    {updateInfo.has_update ? ` → v${updateInfo.latest_version}` : ""}
                  </span>
                )}
              </div>
              <div className="row-inline-actions">
                <button
                  type="button"
                  className="btn sm"
                  disabled={checkingUpdate}
                  onClick={handleCheckUpdate}
                >
                  <RefreshCw size={12} />
                  检查更新
                </button>
                {updateInfo?.has_update && (
                  <button
                    type="button"
                    className="btn sm primary"
                    onClick={async () => {
                      try {
                        const res = await api.installUpdate();
                        onToast(res.message);
                      } catch (e) {
                        onToast(String(e), "err");
                      }
                    }}
                  >
                    <Download size={12} />
                    立即更新
                  </button>
                )}
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
