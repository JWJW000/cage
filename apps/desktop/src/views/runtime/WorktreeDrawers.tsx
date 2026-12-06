import { useEffect, useRef, useState } from "react";
import { InspectorDrawer } from "../../components/ui/InspectorDrawer";
import { MacPopUpButton } from "../../components/ui/MacPopUpButton";
import { MacToggle } from "../../components/ui/MacToggle";
import { SegmentedControl } from "../../components/ui/SegmentedControl";
import { clickableRowProps } from "../../lib/a11y";
import type {
  RepoTrustReport,
  SandboxProfile,
  WorktreeCommitResult,
  WorktreeCreateResult,
  WorktreeDiffReport,
  WorktreeDiscardResult,
} from "../../types";
import { WORKTREE_AGENT_OPTIONS } from "./types";

interface DiffDrawerProps {
  open: boolean;
  activeDiff: WorktreeDiffReport | null;
  onUpdateDiff: (next: WorktreeDiffReport) => void;
  onClose: () => void;
  onInspectWorktreeDiff?: (worktreePath: string, baseRef?: string) => Promise<WorktreeDiffReport | null>;
  onCommitWorktree?: (
    worktreePath: string,
    message: string,
    stageAll: boolean
  ) => Promise<WorktreeCommitResult | null>;
  onDiscardWorktreeChanges?: (
    worktreePath: string,
    files: string[]
  ) => Promise<WorktreeDiscardResult | null>;
}

export function WorktreeDiffDrawer({
  open,
  activeDiff,
  onUpdateDiff,
  onClose,
  onInspectWorktreeDiff,
  onCommitWorktree,
  onDiscardWorktreeChanges,
}: DiffDrawerProps) {
  const [expandedDiffFiles, setExpandedDiffFiles] = useState<Record<string, boolean>>(() => {
    const initExpanded: Record<string, boolean> = {};
    activeDiff?.files.slice(0, 3).forEach((f) => {
      initExpanded[f.path] = true;
    });
    return initExpanded;
  });
  const [commitMessage, setCommitMessage] = useState("");
  const [committingWt, setCommittingWt] = useState(false);
  const [discardingWt, setDiscardingWt] = useState(false);
  const [confirmDiscardTarget, setConfirmDiscardTarget] = useState<string | null>(null);

  if (!open || !activeDiff) return null;

  const handleCommit = async () => {
    if (!onCommitWorktree || committingWt || discardingWt || !commitMessage.trim()) return;
    setCommittingWt(true);
    try {
      const res = await onCommitWorktree(
        activeDiff.worktree_path,
        commitMessage.trim(),
        true
      );
      if (res?.ok) {
        setCommitMessage("");
        if (onInspectWorktreeDiff) {
          const next = await onInspectWorktreeDiff(activeDiff.worktree_path);
          if (next) onUpdateDiff(next);
        }
      }
    } finally {
      setCommittingWt(false);
    }
  };

  return (
    <InspectorDrawer
      title={`变更审查 · ${activeDiff.branch}`}
      onClose={() => {
        setConfirmDiscardTarget(null);
        onClose();
      }}
    >
      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
        <span className="tag muted mono">
          {activeDiff.total_files} 个文件 · +{activeDiff.total_additions} -{activeDiff.total_deletions}
        </span>
        {activeDiff.secret_scan.findings.length === 0 ? (
          <span className="tag emerald">密钥预检通过</span>
        ) : (
          <span className="tag coral">
            拦截 {activeDiff.secret_scan.findings.length} 项风险
          </span>
        )}
        {activeDiff.diff_impact && (
          <span className="tag indigo">
            影响 {activeDiff.diff_impact.total_blast_radius} 文件
          </span>
        )}
      </div>

      {activeDiff.secret_scan.findings.length > 0 && (
        <div className="inset-group" style={{ boxShadow: "none", borderColor: "var(--coral-border)" }}>
          {activeDiff.secret_scan.findings.map((sf, idx) => (
            <div key={`wt-sf-${sf.file}-${sf.line}-${idx}`} className="list-row" style={{ gap: 8 }}>
              <div style={{ minWidth: 0, flex: 1 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                  <span className="tag coral">{sf.rule_id}</span>
                  <strong style={{ fontSize: 11.5 }}>{sf.label}</strong>
                  <span className="mono muted" style={{ fontSize: 10.5 }}>
                    {sf.file}{sf.line > 0 ? `:${sf.line}` : ""}
                  </span>
                </div>
                {sf.masked_preview && (
                  <div className="muted mono truncate" style={{ fontSize: 10.5, marginTop: 2 }}>
                    {sf.masked_preview}
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      {activeDiff.files.length === 0 ? (
        <div className="muted" style={{ textAlign: "center", padding: "24px 8px", fontSize: 12 }}>
          当前工作区无未提交变更
        </div>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          {activeDiff.files.map((file) => {
            const isOpen = Boolean(expandedDiffFiles[file.path]);
            const isConfirmFile = confirmDiscardTarget === file.path;
            const toggleDiff = () =>
              setExpandedDiffFiles((prev) => ({
                ...prev,
                [file.path]: !prev[file.path],
              }));
            return (
              <div key={file.path} className="diff-file-card">
                <div
                  className="diff-file-head"
                  aria-expanded={isOpen}
                  onClick={toggleDiff}
                  {...clickableRowProps(toggleDiff)}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0, flex: 1 }}>
                    <span className="tag muted mono">{file.status}</span>
                    <span className="mono truncate" style={{ fontSize: 11.5, fontWeight: 600 }}>
                      {file.path}
                    </span>
                  </div>
                  <div
                    style={{ display: "flex", alignItems: "center", gap: 5, flexShrink: 0 }}
                    onClick={(e) => e.stopPropagation()}
                  >
                    <span className="mono muted" style={{ fontSize: 10.5 }}>
                      +{file.additions} -{file.deletions}
                    </span>
                    {file.is_binary && <span className="tag muted">二进制文件</span>}
                    {file.truncated && <span className="tag muted">内容已截断</span>}
                    {onDiscardWorktreeChanges && (
                      isConfirmFile ? (
                        <>
                          <button
                            type="button"
                            className="btn danger sm"
                            disabled={discardingWt || committingWt}
                            onClick={async () => {
                              if (discardingWt || committingWt) return;
                              setDiscardingWt(true);
                              try {
                                const res = await onDiscardWorktreeChanges(
                                  activeDiff.worktree_path,
                                  [file.path]
                                );
                                if (res?.ok && onInspectWorktreeDiff) {
                                  const next = await onInspectWorktreeDiff(activeDiff.worktree_path);
                                  if (next) onUpdateDiff(next);
                                }
                                if (res?.ok) setConfirmDiscardTarget(null);
                              } finally {
                                setDiscardingWt(false);
                              }
                            }}
                          >
                            {discardingWt ? "丢弃中" : "确认丢弃"}
                          </button>
                          <button
                            type="button"
                            className="btn ghost sm"
                            onClick={() => setConfirmDiscardTarget(null)}
                          >
                            取消
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          className="btn ghost sm"
                          onClick={() => setConfirmDiscardTarget(file.path)}
                        >
                          丢弃
                        </button>
                      )
                    )}
                  </div>
                </div>
                {isOpen && file.patch && (
                  <div className="mem-diff-box" style={{ borderRadius: 0, borderLeft: "none", borderRight: "none", borderBottom: "none", maxHeight: 180, overflow: "auto" }}>
                    {file.patch.split("\n").map((line, idx) => {
                      const isAdd = line.startsWith("+") && !line.startsWith("+++");
                      const isDel = line.startsWith("-") && !line.startsWith("---");
                      return (
                        <div
                          key={`${file.path}-${idx}`}
                          className={`mem-diff-line ${isAdd ? "mem-diff-add" : isDel ? "mem-diff-del" : ""}`}
                        >
                          <span>{line}</span>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      <div
        style={{
          marginTop: "auto",
          paddingTop: 10,
          borderTop: "1px solid var(--hairline)",
          display: "flex",
          flexDirection: "column",
          gap: 8,
        }}
      >
        <input
          className="mac-input"
          placeholder="输入提交说明"
          title="提交前自动校验敏感信息"
          value={commitMessage}
          onChange={(e) => setCommitMessage(e.target.value)}
          onKeyDown={(e) => {
            if (e.nativeEvent.isComposing || e.keyCode === 229) return;
            if (e.key !== "Enter") return;
            e.preventDefault();
            void handleCommit();
          }}
        />
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
          {onCommitWorktree && (
            <button
              type="button"
              className="btn primary sm"
              disabled={committingWt || discardingWt || !commitMessage.trim()}
              onClick={() => void handleCommit()}
            >
              {committingWt ? "提交中..." : "预检并提交"}
            </button>
          )}
          {onDiscardWorktreeChanges && (
            confirmDiscardTarget === "__all__" ? (
              <>
                <button
                  type="button"
                  className="btn danger sm"
                  disabled={discardingWt || committingWt}
                  onClick={async () => {
                    if (discardingWt || committingWt) return;
                    setDiscardingWt(true);
                    try {
                      const res = await onDiscardWorktreeChanges(activeDiff.worktree_path, []);
                      if (res?.ok && onInspectWorktreeDiff) {
                        const next = await onInspectWorktreeDiff(activeDiff.worktree_path);
                        if (next) onUpdateDiff(next);
                      }
                      if (res?.ok) setConfirmDiscardTarget(null);
                    } finally {
                      setDiscardingWt(false);
                    }
                  }}
                >
                  {discardingWt ? "丢弃中" : "确认丢弃"}
                </button>
                <button
                  type="button"
                  className="btn ghost sm"
                  onClick={() => setConfirmDiscardTarget(null)}
                >
                  取消
                </button>
              </>
            ) : (
              <button
                type="button"
                className="btn danger sm"
                disabled={activeDiff.files.length === 0}
                onClick={() => setConfirmDiscardTarget("__all__")}
              >
                丢弃全部
              </button>
            )
          )}
        </div>
      </div>
    </InspectorDrawer>
  );
}

interface CreateWorktreeDrawerProps {
  open: boolean;
  repoOptions: Array<{ value: string; label: string }>;
  terminalOptions: Array<{ value: string; label: string }>;
  suggestedFreePort: number;
  defaultTerminal: string;
  onClose: () => void;
  onCreateWorktree?: (opts: {
    repoPath: string;
    branch: string;
    baseRef?: string;
    copyEnv: boolean;
    allocatePort: boolean;
    agent?: string;
    profile?: SandboxProfile;
    terminal?: string;
  }) => Promise<WorktreeCreateResult | null>;
  onAuditRepoTrust?: (projectPath: string) => Promise<RepoTrustReport | null>;
}

export function CreateWorktreeDrawer({
  open,
  repoOptions,
  terminalOptions,
  suggestedFreePort,
  defaultTerminal,
  onClose,
  onCreateWorktree,
  onAuditRepoTrust,
}: CreateWorktreeDrawerProps) {
  const [createRepoPath, setCreateRepoPath] = useState("");
  const [createBranch, setCreateBranch] = useState("feat/auth");
  const [createCopyEnv, setCreateCopyEnv] = useState(true);
  const [createAllocatePort, setCreateAllocatePort] = useState(true);
  const [createAgent, setCreateAgent] = useState("claude");
  const [createProfile, setCreateProfile] = useState<SandboxProfile>("strict");
  const [createTerminal, setCreateTerminal] = useState(defaultTerminal);
  const [creatingWorktree, setCreatingWorktree] = useState(false);
  const [createRepoTrust, setCreateRepoTrust] = useState<RepoTrustReport | null>(null);
  const prevRepoOptionsCountRef = useRef(repoOptions.length);

  useEffect(() => {
    const prevCount = prevRepoOptionsCountRef.current;
    prevRepoOptionsCountRef.current = repoOptions.length;
    if (repoOptions.length === 0) {
      if (prevCount > 0 && createRepoPath) setCreateRepoPath("");
      return;
    }
    if (!createRepoPath || !repoOptions.some((o) => o.value === createRepoPath)) {
      setCreateRepoPath(repoOptions[0].value);
    }
  }, [createRepoPath, repoOptions]);

  useEffect(() => {
    if (open) {
      setCreateTerminal(defaultTerminal);
    }
  }, [open, defaultTerminal]);

  useEffect(() => {
    setCreateRepoTrust(null);
    if (!open || !createRepoPath || !onAuditRepoTrust) return;
    let cancelled = false;
    const timer = window.setTimeout(() => {
      onAuditRepoTrust(createRepoPath)
        .then((rep) => {
          if (!cancelled) setCreateRepoTrust(rep);
        })
        .catch(() => {});
    }, 300);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [open, createRepoPath, onAuditRepoTrust]);

  if (!open) return null;

  return (
    <InspectorDrawer title="新建隔离工作区" onClose={onClose}>
      <div className="kv-block">
        <span className="kv-label">所属仓库</span>
        {repoOptions.length > 0 ? (
          <MacPopUpButton
            value={createRepoPath}
            options={repoOptions}
            onChange={setCreateRepoPath}
          />
        ) : (
          <input
            className="mac-input mono"
            value={createRepoPath}
            placeholder="输入 Git 仓库路径"
            onChange={(e) => setCreateRepoPath(e.target.value)}
          />
        )}
      </div>

      <div className="kv-block">
        <span className="kv-label">分支名称</span>
        <input
          className="mac-input mono"
          placeholder="例如 feat/auth"
          title="仅支持字母、数字、斜杠、横线与下划线"
          value={createBranch}
          onChange={(e) => setCreateBranch(e.target.value)}
        />
      </div>

      <div className="inset-group" style={{ boxShadow: "none" }}>
        <div className="list-row">
          <span style={{ fontSize: 12.5, fontWeight: 500 }}>同步环境变量</span>
          <MacToggle
            checked={createCopyEnv}
            onChange={setCreateCopyEnv}
            ariaLabel="同步环境变量"
          />
        </div>
        <div className="list-row">
          <span style={{ fontSize: 12.5, fontWeight: 500 }}>分配独立端口</span>
          <MacToggle
            checked={createAllocatePort}
            onChange={setCreateAllocatePort}
            ariaLabel="分配独立端口"
          />
        </div>
      </div>

      <div className="muted mono" style={{ fontSize: 11 }}>
        可用端口 :{suggestedFreePort} · .worktrees/{createBranch.trim().replace(/\//g, "-") || "feat"}
      </div>

      <div className="kv-block">
        <span className="kv-label">启动 Agent</span>
        <MacPopUpButton
          value={createAgent}
          options={WORKTREE_AGENT_OPTIONS}
          onChange={setCreateAgent}
        />
      </div>

      <div className="kv-block">
        <span className="kv-label">安全档位</span>
        <SegmentedControl<SandboxProfile>
          value={createProfile}
          onChange={setCreateProfile}
          options={[
            { value: "workspace", label: "工作区" },
            { value: "strict", label: "严格模式" },
            { value: "offline", label: "断网隔离" },
            { value: "review", label: "只读审查" },
          ]}
        />
      </div>

      <div className="kv-block">
        <span className="kv-label">目标终端</span>
        <MacPopUpButton
          value={createTerminal}
          options={terminalOptions}
          onChange={setCreateTerminal}
        />
      </div>

      <div
        className="list-row"
        style={{
          borderRadius: 8,
          background: "var(--bg-well)",
          border: "1px solid var(--border-subtle)",
          padding: "7px 10px",
        }}
      >
        <span style={{ fontSize: 12, fontWeight: 500 }}>工作区信任</span>
        <span
          className={`tag ${
            !createRepoTrust
              ? "muted"
              : createRepoTrust.trust_level === "danger"
              ? "coral"
              : createRepoTrust.trust_level === "caution"
              ? "amber"
              : "emerald"
          }`}
        >
          {!createRepoTrust
            ? "待检测"
            : createRepoTrust.trust_level === "danger"
            ? "高风险"
            : createRepoTrust.trust_level === "caution"
            ? "需确认"
            : "可信"}
        </span>
      </div>

      <div style={{ display: "flex", gap: 6, flexWrap: "wrap", paddingTop: 4 }}>
        {onCreateWorktree && (
          <>
            <button
              type="button"
              className="btn primary sm"
              disabled={creatingWorktree || !createRepoPath.trim() || !createBranch.trim()}
              onClick={async () => {
                setCreatingWorktree(true);
                try {
                  const res = await onCreateWorktree({
                    repoPath: createRepoPath.trim(),
                    branch: createBranch.trim(),
                    copyEnv: createCopyEnv,
                    allocatePort: createAllocatePort,
                    agent: createAgent,
                    profile: createProfile,
                    terminal: createTerminal,
                  });
                  if (res?.ok) onClose();
                } finally {
                  setCreatingWorktree(false);
                }
              }}
            >
              创建并启动
            </button>
            <button
              type="button"
              className="btn sm"
              disabled={creatingWorktree || !createRepoPath.trim() || !createBranch.trim()}
              onClick={async () => {
                setCreatingWorktree(true);
                try {
                  const res = await onCreateWorktree({
                    repoPath: createRepoPath.trim(),
                    branch: createBranch.trim(),
                    copyEnv: createCopyEnv,
                    allocatePort: createAllocatePort,
                  });
                  if (res?.ok) onClose();
                } finally {
                  setCreatingWorktree(false);
                }
              }}
            >
              仅创建工作区
            </button>
          </>
        )}
      </div>
    </InspectorDrawer>
  );
}
