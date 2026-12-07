import { useEffect, useMemo, useState } from "react";
import { Copy, Lock, Terminal, Trash2 } from "lucide-react";
import { MacPopUpButton } from "../../components/ui/MacPopUpButton";
import { MacToggle } from "../../components/ui/MacToggle";
import { SegmentedControl } from "../../components/ui/SegmentedControl";
import type {
  CageConfig,
  LaunchPreset,
  RepoTrustReport,
  SandboxEnvPolicy,
  SandboxProfile,
  SandboxProfilePreview,
  StatusSnapshot,
} from "../../types";

import { WORKTREE_AGENT_OPTIONS as SANDBOX_AGENT_OPTIONS } from "../runtime/types";

interface GuardSandboxPanelProps {
  status: StatusSnapshot;
  selectedWorkspace: string;
  onSelectWorkspace: (ws: string) => void;
  projectOptions: { value: string; label: string }[];
  terminalOptions: { value: string; label: string }[];
  onPreviewSandbox: (
    profile: SandboxProfile,
    workspace?: string,
    envPolicy?: SandboxEnvPolicy,
    allowWrite?: string[],
    passEnv?: string[]
  ) => Promise<SandboxProfilePreview | null>;
  onLaunchSandboxTerminal?: (
    profile: SandboxProfile,
    workspace: string,
    agent: string,
    envPolicy?: SandboxEnvPolicy,
    allowWrite?: string[],
    terminal?: string,
    passEnv?: string[],
    checkpoint?: boolean
  ) => Promise<void>;
  onAuditRepoTrust?: (projectPath: string) => Promise<RepoTrustReport | null>;
  onUpsertLaunchPreset?: (preset: LaunchPreset) => Promise<boolean | void>;
  onDeleteLaunchPreset?: (name: string) => Promise<void>;
  onSaveConfig?: (next: CageConfig) => void;
  onCopy: (text: string, label: string) => void;
}

export function GuardSandboxPanel({
  status,
  selectedWorkspace,
  onSelectWorkspace,
  projectOptions,
  terminalOptions,
  onPreviewSandbox,
  onLaunchSandboxTerminal,
  onAuditRepoTrust,
  onUpsertLaunchPreset,
  onDeleteLaunchPreset,
  onSaveConfig,
  onCopy,
}: GuardSandboxPanelProps) {
  const [sandboxProfile, setSandboxProfile] = useState<SandboxProfile>("strict");
  const [envPolicy, setEnvPolicy] = useState<SandboxEnvPolicy>("scrub");
  const [extraWriteDraft, setExtraWriteDraft] = useState("");
  const [debouncedExtraWrite, setDebouncedExtraWrite] = useState("");
  const [sandboxTerminal, setSandboxTerminal] = useState(
    () => status.config.preferred_terminal ?? "auto"
  );
  const [showStrippedKeys, setShowStrippedKeys] = useState(false);
  const [activePassEnv, setActivePassEnv] = useState<string[]>([]);
  const [presetNameDraft, setPresetNameDraft] = useState("");
  const [repoTrust, setRepoTrust] = useState<RepoTrustReport | null>(null);
  const [sandboxAgent, setSandboxAgent] = useState("claude");
  const [sandboxPreview, setSandboxPreview] = useState<SandboxProfilePreview | null>(null);
  const [launchingSandbox, setLaunchingSandbox] = useState(false);
  const [showSbpl, setShowSbpl] = useState(false);
  const [sandboxAutoCheckpoint, setSandboxAutoCheckpoint] = useState<boolean>(
    () => (status.config.auto_checkpoint_mode ?? "risky") !== "off"
  );
  const [confirmDeletePresetName, setConfirmDeletePresetName] = useState<string | null>(null);
  const [deletingPresetName, setDeletingPresetName] = useState<string | null>(null);
  const [savingPreset, setSavingPreset] = useState(false);

  const parseAllowWriteDraft = (raw: string) =>
    raw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedExtraWrite(extraWriteDraft), 300);
    return () => window.clearTimeout(t);
  }, [extraWriteDraft]);

  const parsedAllowWrite = useMemo(
    () => parseAllowWriteDraft(debouncedExtraWrite),
    [debouncedExtraWrite]
  );

  useEffect(() => {
    let cancelled = false;
    onPreviewSandbox(
      sandboxProfile,
      selectedWorkspace || undefined,
      envPolicy,
      sandboxProfile === "review" ? [] : parsedAllowWrite,
      activePassEnv
    )
      .then((p) => {
        if (!cancelled) setSandboxPreview(p);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [sandboxProfile, selectedWorkspace, envPolicy, parsedAllowWrite, activePassEnv, onPreviewSandbox]);

  useEffect(() => {
    setRepoTrust(null);
    if (!selectedWorkspace || !onAuditRepoTrust) return;
    let cancelled = false;
    onAuditRepoTrust(selectedWorkspace)
      .then((rep) => {
        if (!cancelled) setRepoTrust(rep);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [selectedWorkspace, onAuditRepoTrust]);

  return (
    <div>
      <div className="group-caption">隔离沙箱</div>
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
            <Lock size={14} style={{ color: "var(--emerald)" }} />
            <strong style={{ fontSize: 13 }}>沙箱隔离运行</strong>
            {sandboxPreview && (
              <>
                <span className="tag emerald">禁读凭据 · {sandboxPreview.denied_read_paths.length}</span>
                <span className="tag muted">
                  {sandboxPreview.network_mode === "loopback-only" ? "仅本地回环" : "允许出网"}
                </span>
              </>
            )}
            <span className="muted" style={{ fontSize: 11.5 }}>工作区信任</span>
            <span
              className={`tag ${
                !repoTrust
                  ? "muted"
                  : repoTrust.trust_level === "danger"
                  ? "coral"
                  : repoTrust.trust_level === "caution"
                  ? "amber"
                  : "emerald"
              }`}
            >
              {!repoTrust
                ? "待检测"
                : repoTrust.trust_level === "danger"
                ? "高风险"
                : repoTrust.trust_level === "caution"
                ? "需确认"
                : "可信"}
            </span>
          </div>
          <SegmentedControl<SandboxProfile>
            value={sandboxProfile}
            onChange={(next) => {
              setSandboxProfile(next);
              setEnvPolicy(next === "workspace" ? "inherit" : "scrub");
              if (next === "offline" || next === "review") {
                setActivePassEnv([]);
              }
            }}
            options={[
              { value: "workspace", label: "工作区" },
              { value: "strict", label: "严格模式" },
              { value: "offline", label: "断网隔离" },
              { value: "review", label: "只读审查" },
            ]}
          />
        </div>

        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap", minWidth: 0 }}>
            {projectOptions.length > 0 ? (
              <MacPopUpButton
                value={selectedWorkspace}
                options={projectOptions}
                onChange={onSelectWorkspace}
              />
            ) : (
              <input
                className="mac-input mono"
                style={{ width: 220 }}
                placeholder="输入工作区绝对路径"
                value={selectedWorkspace}
                onChange={(e) => onSelectWorkspace(e.target.value)}
              />
            )}
            <MacPopUpButton
              value={sandboxAgent}
              options={SANDBOX_AGENT_OPTIONS}
              onChange={setSandboxAgent}
            />
            <span className="muted" style={{ fontSize: 11.5 }}>目标终端</span>
            <MacPopUpButton
              value={sandboxTerminal}
              options={terminalOptions}
              onChange={setSandboxTerminal}
            />
          </div>
          {onLaunchSandboxTerminal && (
            <button
              type="button"
              className="btn primary sm"
              disabled={launchingSandbox || !(selectedWorkspace || sandboxPreview?.workspace)}
              onClick={async () => {
                const ws = selectedWorkspace || sandboxPreview?.workspace || "";
                if (!ws) return;
                const immediateAllowWrite =
                  sandboxProfile === "review" ? [] : parseAllowWriteDraft(extraWriteDraft);
                setLaunchingSandbox(true);
                try {
                  await onLaunchSandboxTerminal(
                    sandboxProfile,
                    ws,
                    sandboxAgent,
                    envPolicy,
                    immediateAllowWrite,
                    sandboxTerminal,
                    activePassEnv,
                    sandboxAutoCheckpoint
                  );
                } finally {
                  setLaunchingSandbox(false);
                }
              }}
            >
              <Terminal size={12} />
              <span>{launchingSandbox ? "启动中..." : "在终端启动"}</span>
            </button>
          )}
        </div>

        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
          <label style={{ display: "inline-flex", alignItems: "center", gap: 8, fontSize: 12.5, cursor: "pointer" }}>
            <span style={{ fontWeight: 500 }}>环境变量隔离</span>
            <MacToggle
              checked={envPolicy === "scrub"}
              title="启动沙箱前剥离敏感环境变量"
              onChange={(checked) => {
                setEnvPolicy(checked ? "scrub" : "inherit");
              }}
            />
          </label>
          <label style={{ display: "inline-flex", alignItems: "center", gap: 8, fontSize: 12.5, cursor: "pointer" }}>
            <span style={{ fontWeight: 500 }}>启动前自动快照</span>
            <MacToggle
              checked={sandboxAutoCheckpoint}
              title="启动沙箱前先保存影子快照"
              onChange={setSandboxAutoCheckpoint}
            />
          </label>
          {onSaveConfig && (
            <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <span className="muted" style={{ fontSize: 12 }}>自动快照策略</span>
              <SegmentedControl<string>
                value={status.config.auto_checkpoint_mode ?? "risky"}
                onChange={(mode) => {
                  setSandboxAutoCheckpoint(mode !== "off");
                  onSaveConfig({ ...status.config, auto_checkpoint_mode: mode });
                }}
                options={[
                  { value: "off", label: "关闭" },
                  { value: "risky", label: "高危前" },
                  { value: "turn", label: "每轮" },
                ]}
              />
            </div>
          )}
          <button
            type="button"
            className="btn ghost sm"
            onClick={() => setShowStrippedKeys((v) => !v)}
          >
            <span className="tag muted mono">
              已屏蔽 · {sandboxPreview?.stripped_env_keys?.length ?? 0} 项变量
            </span>
          </button>
          <div style={{ display: "flex", alignItems: "center", gap: 6, flex: 1, minWidth: 220 }}>
            <span className="muted" style={{ fontSize: 12, whiteSpace: "nowrap" }}>额外可写目录</span>
            <input
              className="mac-input mono"
              style={{ flex: 1 }}
              placeholder="多个路径以逗号分隔"
              title="仅对工作区与严格模式生效"
              disabled={sandboxProfile === "review"}
              value={extraWriteDraft}
              onChange={(e) => {
                setExtraWriteDraft(e.target.value);
              }}
            />
          </div>
        </div>

        {showStrippedKeys && (
          <div className="kv-code mono" style={{ fontSize: 11 }}>
            {(sandboxPreview?.stripped_env_keys ?? []).length > 0
              ? sandboxPreview!.stripped_env_keys!.join(", ")
              : "当前策略未屏蔽任何环境变量"}
          </div>
        )}

        {activePassEnv.length > 0 && (
          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
            <span className="muted" style={{ fontSize: 12 }}>透传变量 · {activePassEnv.length}</span>
            {activePassEnv.map((envKey) => (
              <span
                key={envKey}
                className="tag amber mono"
                style={{ display: "inline-flex", alignItems: "center", gap: 4 }}
              >
                <span>{envKey}</span>
                <button
                  type="button"
                  className="icon-btn"
                  style={{ width: 14, height: 14, fontSize: 11, lineHeight: 1 }}
                  title={`移除透传变量 ${envKey}`}
                  aria-label={`移除透传变量 ${envKey}`}
                  onClick={() =>
                    setActivePassEnv((prev) => prev.filter((k) => k !== envKey))
                  }
                >
                  ×
                </button>
              </span>
            ))}
            <button
              type="button"
              className="btn ghost sm"
              style={{ height: 22, padding: "0 6px", fontSize: 11 }}
              onClick={() => setActivePassEnv([])}
            >
              清空透传
            </button>
          </div>
        )}

        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap", paddingTop: 4, borderTop: "1px solid var(--hairline)" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
            <span className="muted" style={{ fontSize: 12 }}>快捷启动预设</span>
            {(status.config.launch_presets ?? []).map((p) => {
              const prof = (["workspace", "strict", "offline", "review"].includes(p.sandbox_profile)
                ? p.sandbox_profile
                : "strict") as SandboxProfile;
              const envPol: SandboxEnvPolicy = p.env_policy === "inherit" ? "inherit" : "scrub";
              return (
                <span key={p.name} style={{ display: "inline-flex", alignItems: "center", gap: 3 }}>
                  <button
                    type="button"
                    className="btn sm"
                    title="载入该预设配置"
                    onClick={() => {
                      setSandboxProfile(prof);
                      setEnvPolicy(envPol);
                      setSandboxAgent(p.agent || "claude");
                      setSandboxTerminal(p.terminal_id || "auto");
                      setExtraWriteDraft((p.allow_write ?? []).join(", "));
                      setActivePassEnv(p.pass_env ?? []);
                      setPresetNameDraft(p.name);
                    }}
                  >
                    {p.name}
                  </button>
                  {onLaunchSandboxTerminal && (
                    <button
                      type="button"
                      className="icon-btn"
                      style={{ width: 22, height: 22, color: "var(--accent)" }}
                      title={`立即按「${p.name}」启动终端`}
                      disabled={launchingSandbox || !(selectedWorkspace || sandboxPreview?.workspace)}
                      onClick={async () => {
                        const ws = selectedWorkspace || sandboxPreview?.workspace || "";
                        if (!ws) return;
                        setLaunchingSandbox(true);
                        try {
                          await onLaunchSandboxTerminal(
                            prof,
                            ws,
                            p.agent || "claude",
                            envPol,
                            prof === "review" ? [] : (p.allow_write ?? []),
                            p.terminal_id || "auto",
                            p.pass_env ?? [],
                            sandboxAutoCheckpoint && prof !== "review"
                          );
                        } finally {
                          setLaunchingSandbox(false);
                        }
                      }}
                    >
                      <Terminal size={11} />
                    </button>
                  )}
                  {onDeleteLaunchPreset &&
                    (confirmDeletePresetName === p.name ? (
                      <>
                        <button
                          type="button"
                          className="btn danger sm"
                          style={{ height: 22, padding: "0 6px", fontSize: 10.5 }}
                          disabled={deletingPresetName !== null}
                          onClick={async () => {
                            setDeletingPresetName(p.name);
                            try {
                              await onDeleteLaunchPreset(p.name);
                              setConfirmDeletePresetName(null);
                            } finally {
                              setDeletingPresetName(null);
                            }
                          }}
                        >
                          {deletingPresetName === p.name ? "删除中" : "确认"}
                        </button>
                        <button
                          type="button"
                          className="btn ghost sm"
                          style={{ height: 22, padding: "0 5px", fontSize: 10.5 }}
                          onClick={() => setConfirmDeletePresetName(null)}
                        >
                          取消
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        className="icon-btn"
                        style={{ width: 20, height: 20, color: "var(--coral)" }}
                        title={`删除预设 ${p.name}`}
                        onClick={() => setConfirmDeletePresetName(p.name)}
                      >
                        <Trash2 size={10} />
                      </button>
                    ))}
                </span>
              );
            })}
          </div>
          {onUpsertLaunchPreset && (
            <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
              <input
                className="mac-input"
                style={{ width: 130 }}
                placeholder="预设名称"
                value={presetNameDraft}
                onChange={(e) => setPresetNameDraft(e.target.value)}
              />
              <button
                type="button"
                className="btn sm"
                disabled={savingPreset || !presetNameDraft.trim()}
                onClick={async () => {
                  if (savingPreset) return;
                  const immediateAllowWrite =
                    sandboxProfile === "review" ? [] : parseAllowWriteDraft(extraWriteDraft);
                  const trimmedPresetName = presetNameDraft.trim();
                  const existingPreset = (status.config.launch_presets ?? []).find(
                    (p) => p.name.trim().toLowerCase() === trimmedPresetName.toLowerCase()
                  );
                  setSavingPreset(true);
                  try {
                    const ok = await onUpsertLaunchPreset({
                      name: trimmedPresetName,
                      agent: sandboxAgent,
                      sandbox_profile: sandboxProfile,
                      env_policy: envPolicy,
                      terminal_id: sandboxTerminal,
                      allow_write: immediateAllowWrite,
                      pass_env: activePassEnv,
                      prompt_prefix: existingPreset?.prompt_prefix ?? "",
                    });
                    if (ok !== false) {
                      setPresetNameDraft("");
                    }
                  } finally {
                    setSavingPreset(false);
                  }
                }}
              >
                {savingPreset ? "保存中" : "保存为预设"}
              </button>
            </div>
          )}
        </div>

        {sandboxPreview && (
          <>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
              {sandboxPreview.sample_commands.map((cmd) => (
                <button
                  key={cmd}
                  type="button"
                  className="btn sm mono"
                  onClick={() => onCopy(cmd, cmd)}
                >
                  <Copy size={11} /> {cmd}
                </button>
              ))}
              <button
                type="button"
                className="btn ghost sm"
                onClick={() => setShowSbpl((v) => !v)}
              >
                {showSbpl ? "收起策略" : "查看策略"}
              </button>
            </div>
            {showSbpl && (
              <pre className="kv-code" style={{ maxHeight: 160, overflow: "auto", margin: 0 }}>
                {sandboxPreview.seatbelt_sbpl}
              </pre>
            )}
          </>
        )}
      </div>
    </div>
  );
}
