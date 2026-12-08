import { useEffect, useMemo, useState } from "react";
import { Play, X } from "lucide-react";
import { MacToggle } from "./ui/MacToggle";
import { ESCAPE_PRIORITY, useEscapeLayer } from "./ui/escapeStack";
import type {
  CageConfig,
  CodingAgentInfo,
  InstalledApp,
  WorktreeDispatchOptions,
  WorktreeRepoGroup,
} from "../types";

interface Props {
  open: boolean;
  repos: WorktreeRepoGroup[];
  defaultRepoPath: string | null;
  agents: CodingAgentInfo[];
  terminals: InstalledApp[];
  config: CageConfig;
  busy: boolean;
  onClose: () => void;
  onSubmit: (opts: WorktreeDispatchOptions) => Promise<void>;
}

function previewSlug(task: string): string {
  const clean = task
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9/_-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 36);
  return clean ? `agent/${clean}` : "agent/task";
}

export function DispatchModal({
  open,
  repos,
  defaultRepoPath,
  agents,
  terminals,
  config,
  busy,
  onClose,
  onSubmit,
}: Props) {
  const [repoPath, setRepoPath] = useState(defaultRepoPath ?? repos[0]?.main_worktree_path ?? "");
  const [task, setTask] = useState("");
  const [customBranch, setCustomBranch] = useState("");
  const [prompt, setPrompt] = useState("");
  const [agent, setAgent] = useState(config.default_agent || "claude");
  const [sandboxEnabled, setSandboxEnabled] = useState(config.default_sandbox_profile !== "off");
  const [copyEnv, setCopyEnv] = useState(true);
  const [allocatePort, setAllocatePort] = useState(true);
  const [createCheckpoint, setCreateCheckpoint] = useState(true);
  const [launchTerminal, setLaunchTerminal] = useState(true);
  const [terminalId, setTerminalId] = useState(config.preferred_terminal || "auto");
  const [err, setErr] = useState<string | null>(null);

  useEscapeLayer(open, ESCAPE_PRIORITY.MODAL, onClose);

  useEffect(() => {
    if (!open) return;
    setRepoPath((prev) => prev || defaultRepoPath || repos[0]?.main_worktree_path || "");
    setAgent(config.default_agent || agents.find((a) => a.installed)?.id || "claude");
    setSandboxEnabled(config.default_sandbox_profile !== "off");
    setTerminalId(config.preferred_terminal || "auto");
    setErr(null);
  }, [open, defaultRepoPath, repos, config, agents]);

  const branchPreview = useMemo(
    () => (customBranch.trim() ? customBranch.trim() : previewSlug(task)),
    [customBranch, task]
  );

  if (!open) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!repoPath.trim()) {
      setErr("请先选择一个本地 Git 仓库");
      return;
    }
    if (!task.trim() && !customBranch.trim()) {
      setErr("请输入任务标题或分支名");
      return;
    }
    setErr(null);
    try {
      await onSubmit({
        repo_path: repoPath.trim(),
        branch: customBranch.trim() || null,
        task: task.trim() || customBranch.trim(),
        base_ref: null,
        prompt: prompt.trim() || null,
        agent,
        sandbox_profile: sandboxEnabled
          ? config.default_sandbox_profile !== "off"
            ? config.default_sandbox_profile
            : "workspace"
          : "off",
        copy_env: copyEnv,
        allocate_port: allocatePort,
        link_deps: false,
        create_checkpoint: createCheckpoint,
        terminal_id: terminalId,
        launch_terminal: launchTerminal,
      });
      setTask("");
      setCustomBranch("");
      setPrompt("");
      onClose();
    } catch (e2) {
      setErr(String(e2));
    }
  };

  return (
    <div className="modal-backdrop" onMouseDown={onClose}>
      <div
        className="modal-card"
        role="dialog"
        aria-modal="true"
        aria-label="新建并行任务"
        onMouseDown={(e) => e.stopPropagation()}
      >
        <div className="modal-head">
          <div className="modal-title">新建并行任务</div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="关闭">
            <X size={15} />
          </button>
        </div>

        <form className="modal-body" onSubmit={handleSubmit}>
          <div className="form-field">
            <label className="form-label">仓库</label>
            <select
              className="mac-select"
              value={repoPath}
              onChange={(e) => setRepoPath(e.target.value)}
            >
              {repos.map((r) => (
                <option key={r.main_worktree_path} value={r.main_worktree_path}>
                  {r.repo_name} · {r.main_worktree_path}
                </option>
              ))}
            </select>
          </div>

          <div className="form-grid-2">
            <div className="form-field">
              <label className="form-label">任务名称</label>
              <input
                type="text"
                className="mac-input"
                autoFocus
                placeholder="例如：Implement OAuth PKCE"
                value={task}
                onChange={(e) => setTask(e.target.value)}
              />
            </div>
            <div className="form-field">
              <label className="form-label">分支</label>
              <input
                type="text"
                className="mac-input mono"
                placeholder={branchPreview}
                value={customBranch}
                onChange={(e) => setCustomBranch(e.target.value)}
              />
            </div>
          </div>

          <div className="form-field">
            <label className="form-label">执行 Agent</label>
            <div className="agent-chip-row">
              {agents.map((a) => (
                <button
                  key={a.id}
                  type="button"
                  className={`agent-chip ${agent === a.id ? "active" : ""}`}
                  onClick={() => setAgent(a.id)}
                >
                  <span className={`dot ${a.installed ? "emerald" : "muted"}`} />
                  <span>{a.name}</span>
                </button>
              ))}
              <button
                type="button"
                className={`agent-chip ${agent === "none" ? "active" : ""}`}
                onClick={() => setAgent("none")}
              >
                <span>仅建工作区</span>
              </button>
            </div>
          </div>

          <div className="form-field">
            <label className="form-label">任务指令</label>
            <textarea
              className="mac-textarea"
              rows={3}
              placeholder="输入给 Agent 的目标、验收条件或范围"
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
            />
          </div>

          <div className="toggle-grid">
            <div className="toggle-cell">
              <span>同步 .env</span>
              <MacToggle checked={copyEnv} onChange={setCopyEnv} ariaLabel="同步 .env" />
            </div>
            <div className="toggle-cell">
              <span>独立端口</span>
              <MacToggle checked={allocatePort} onChange={setAllocatePort} ariaLabel="独立端口" />
            </div>
            <div className="toggle-cell">
              <span>初始快照</span>
              <MacToggle
                checked={createCheckpoint}
                onChange={setCreateCheckpoint}
                ariaLabel="初始快照"
              />
            </div>
            <div className="toggle-cell">
              <span>沙箱隔离</span>
              <MacToggle
                checked={sandboxEnabled}
                onChange={setSandboxEnabled}
                ariaLabel="沙箱隔离"
              />
            </div>
          </div>

          <div className="form-row-inline">
            <div className="toggle-cell compact">
              <span>启动终端</span>
              <MacToggle
                checked={launchTerminal}
                onChange={setLaunchTerminal}
                ariaLabel="启动终端"
              />
            </div>
            {launchTerminal && (
              <select
                className="mac-select compact"
                value={terminalId}
                onChange={(e) => setTerminalId(e.target.value)}
              >
                <option value="auto">自动选择终端</option>
                {terminals.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              </select>
            )}
          </div>

          {err && <div className="inline-banner coral">{err}</div>}

          <div className="modal-foot">
            <span className="mono muted truncate">{branchPreview}</span>
            <div className="row-inline-actions">
              <button type="button" className="btn ghost" onClick={onClose}>
                取消
              </button>
              <button type="submit" className="btn primary" disabled={busy}>
                <Play size={13} />
                {busy ? "创建中…" : "创建并启动"}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
