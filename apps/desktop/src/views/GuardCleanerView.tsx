import { Suspense, lazy, useEffect, useMemo, useState } from "react";
import { Copy, Wrench } from "lucide-react";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import type {
  CageConfig,
  GuardVerdict,
  InstalledApp,
  LaunchPreset,
  MemoryGitHookStatus,
  PreCommitGateReport,
  RepoTrustReport,
  SandboxEnvPolicy,
  SandboxProfile,
  SandboxProfilePreview,
  StagedSecretsReport,
  StatusSnapshot,
  ToolTraceReport,
} from "../types";
import {
  fmtBytes,
  isAutoFixableAudit,
  sevLabel,
  sevTone,
  terminalDisplayLabel,
} from "../utils";
import { GuardGitGatePanel } from "./guard/GuardGitGatePanel";
import { GuardEventsTimeline, GuardRulesPanel } from "./guard/GuardRulesPanel";
import { GuardSandboxPanel } from "./guard/GuardSandboxPanel";

const GuardCleanerTab = lazy(() =>
  import("./guard/GuardCleanerTab").then((m) => ({ default: m.GuardCleanerTab }))
);
const GuardTraceTab = lazy(() =>
  import("./guard/GuardTraceTab").then((m) => ({ default: m.GuardTraceTab }))
);

export type GuardTab = "guard" | "trace" | "cleaner" | "audit";

interface Props {
  status: StatusSnapshot;
  activeTab: GuardTab;
  onTabChange: (tab: GuardTab) => void;
  availableTerminals?: InstalledApp[];
  guardVerdict: GuardVerdict | null;
  onCheckCommand: (cmd: string) => void;
  onInstallAgentHook: (agentId: string, dryRun: boolean) => Promise<void> | void;
  onUninstallAgentHook: (agentId: string, dryRun: boolean) => Promise<void> | void;
  onSetRuleMode: (ruleId: string, mode: string) => void;
  onAddCustomRule: (
    name: string,
    pattern: string,
    decision: string,
    reason: string
  ) => Promise<boolean | void> | void;
  onDeleteCustomRule: (ruleId: string) => Promise<void> | void;
  onCleanCaches: (ids: string[], dryRun: boolean) => void;
  onRescanCaches: () => void;
  onAutoFix: (id: string, target: string) => Promise<void> | void;
  onPreviewSandbox?: (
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
  onRunPreCommitGate?: (projectPath: string) => Promise<PreCommitGateReport | null>;
  onScanStagedSecrets?: (
    projectPath: string,
    baseRef?: string
  ) => Promise<StagedSecretsReport | null>;
  onGetPreCommitHookStatus?: (projectPath: string) => Promise<MemoryGitHookStatus | null>;
  onTogglePreCommitHook?: (
    projectPath: string,
    currentlyInstalled: boolean
  ) => Promise<MemoryGitHookStatus | null>;
  toolTrace?: ToolTraceReport | null;
  loadingToolTrace?: boolean;
  onRefreshToolTrace?: (hours?: number) => Promise<void> | void;
  onResetToolTraceLoop?: (cwd?: string) => Promise<void>;
  onSaveConfig?: (next: CageConfig) => void;
  onOpenMcpGateway?: () => void;
  onDisableMcpByName?: (serverName: string) => void;
  onOpenPath: (path: string) => void;
  onCopy: (text: string, label: string) => void;
}

export function GuardCleanerView({
  status,
  activeTab: tab,
  onTabChange: setTab,
  availableTerminals = [],
  guardVerdict,
  onCheckCommand,
  onInstallAgentHook,
  onUninstallAgentHook,
  onSetRuleMode,
  onAddCustomRule,
  onDeleteCustomRule,
  onCleanCaches,
  onRescanCaches,
  onAutoFix,
  onPreviewSandbox,
  onLaunchSandboxTerminal,
  onAuditRepoTrust,
  onUpsertLaunchPreset,
  onDeleteLaunchPreset,
  onRunPreCommitGate,
  onScanStagedSecrets,
  onGetPreCommitHookStatus,
  onTogglePreCommitHook,
  toolTrace = null,
  loadingToolTrace = false,
  onRefreshToolTrace,
  onResetToolTraceLoop,
  onSaveConfig,
  onOpenMcpGateway,
  onDisableMcpByName,
  onOpenPath,
  onCopy,
}: Props) {
  const projectOptions = useMemo(
    () =>
      status.memory_overview.projects
        .filter((p) => !p.is_global && p.path && p.path !== "/")
        .map((p) => ({ value: p.path, label: p.name })),
    [status.memory_overview.projects]
  );

  const terminalOptions = useMemo(() => {
    const list =
      availableTerminals.length > 0
        ? availableTerminals
        : status.installed_apps.filter((a) => a.kind === "terminal");
    return [
      { value: "auto", label: "自动检测" },
      ...list.map((app) => ({ value: app.id, label: terminalDisplayLabel(app) })),
    ];
  }, [availableTerminals, status.installed_apps]);

  const [selectedWorkspace, setSelectedWorkspace] = useState<string>(
    () => projectOptions[0]?.value ?? ""
  );
  const [fixingFindingKey, setFixingFindingKey] = useState<string | null>(null);

  useEffect(() => {
    if (!selectedWorkspace && projectOptions.length > 0) {
      setSelectedWorkspace(projectOptions[0].value);
    }
  }, [projectOptions, selectedWorkspace]);

  return (
    <>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
        <SegmentedControl
          value={tab}
          onChange={setTab}
          options={[
            { value: "guard", label: "主动护栏" },
            {
              value: "trace",
              label:
                toolTrace && toolTrace.loop_alerts.length > 0
                  ? `工具追踪 · ${toolTrace.loop_alerts.length} 告警`
                  : "工具追踪",
            },
            {
              value: "cleaner",
              label: `空间清理 · ${fmtBytes(status.cleaner.total_reclaimable_bytes)}`,
            },
            { value: "audit", label: `安全体检 · ${status.audit.findings.length}` },
          ]}
        />
      </div>

      {tab === "guard" && (
        <>
          <GuardRulesPanel
            status={status}
            guardVerdict={guardVerdict}
            onCheckCommand={onCheckCommand}
            onInstallAgentHook={onInstallAgentHook}
            onUninstallAgentHook={onUninstallAgentHook}
            onSetRuleMode={onSetRuleMode}
            onAddCustomRule={onAddCustomRule}
            onDeleteCustomRule={onDeleteCustomRule}
          />
          {onPreviewSandbox && (
            <GuardSandboxPanel
              status={status}
              selectedWorkspace={selectedWorkspace}
              onSelectWorkspace={setSelectedWorkspace}
              projectOptions={projectOptions}
              terminalOptions={terminalOptions}
              onPreviewSandbox={onPreviewSandbox}
              onLaunchSandboxTerminal={onLaunchSandboxTerminal}
              onAuditRepoTrust={onAuditRepoTrust}
              onUpsertLaunchPreset={onUpsertLaunchPreset}
              onDeleteLaunchPreset={onDeleteLaunchPreset}
              onSaveConfig={onSaveConfig}
              onCopy={onCopy}
            />
          )}
          {onRunPreCommitGate && (
            <GuardGitGatePanel
              selectedWorkspace={selectedWorkspace}
              onSelectWorkspace={setSelectedWorkspace}
              projectOptions={projectOptions}
              onRunPreCommitGate={onRunPreCommitGate}
              onScanStagedSecrets={onScanStagedSecrets}
              onGetPreCommitHookStatus={onGetPreCommitHookStatus}
              onTogglePreCommitHook={onTogglePreCommitHook}
            />
          )}
          <GuardEventsTimeline status={status} />
        </>
      )}

      {tab === "trace" && (
        <Suspense fallback={<div className="skeleton" style={{ height: 240 }} />}>
          <GuardTraceTab
            status={status}
            toolTrace={toolTrace}
            loadingToolTrace={loadingToolTrace}
            onRefreshToolTrace={onRefreshToolTrace}
            onResetToolTraceLoop={onResetToolTraceLoop}
            onSaveConfig={onSaveConfig}
            onOpenMcpGateway={onOpenMcpGateway}
            onDisableMcpByName={onDisableMcpByName}
            onSwitchToGuardTab={() => setTab("guard")}
          />
        </Suspense>
      )}

      {tab === "cleaner" && (
        <Suspense fallback={<div className="skeleton" style={{ height: 240 }} />}>
          <GuardCleanerTab
            status={status}
            onCleanCaches={onCleanCaches}
            onRescanCaches={onRescanCaches}
            onOpenPath={onOpenPath}
          />
        </Suspense>
      )}

      {tab === "audit" && (
        <div className="inset-group">
          {status.audit.findings.length === 0 ? (
            <div className="list-row" style={{ justifyContent: "center", padding: 28, color: "var(--emerald)" }}>
              所有安全审计项全部通过，当前健康度 100 分。
            </div>
          ) : (
            status.audit.findings.map((f, idx) => {
              const canFix = isAutoFixableAudit(f.id);
              return (
                <div
                  key={`${f.id}-${idx}`}
                  className="list-row"
                  style={{ flexDirection: "column", alignItems: "stretch", gap: 6, padding: "12px 16px" }}
                >
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap", minWidth: 0 }}>
                      <span className={`tag ${sevTone(f.severity)}`}>{sevLabel(f.severity)}</span>
                      <strong>{f.title}</strong>
                      <span className="muted mono" style={{ fontSize: 11 }}>{f.id}</span>
                    </div>
                    <div style={{ display: "flex", gap: 6, flexShrink: 0 }}>
                      {canFix && (
                        <button
                          className="btn success sm"
                          disabled={fixingFindingKey !== null}
                          onClick={async () => {
                            const key = `${f.id}::${f.target}`;
                            setFixingFindingKey(key);
                            try {
                              await onAutoFix(f.id, f.target);
                            } finally {
                              setFixingFindingKey(null);
                            }
                          }}
                        >
                          <Wrench size={11} />{" "}
                          {fixingFindingKey === `${f.id}::${f.target}` ? "修复中" : "一键修复"}
                        </button>
                      )}
                      <button
                        className="btn ghost sm"
                        onClick={() => onCopy(f.remediation, "修复建议")}
                      >
                        <Copy size={11} /> 复制建议
                      </button>
                    </div>
                  </div>
                  <div className="secondary" style={{ fontSize: 12 }}>{f.detail}</div>
                  <div className="kv-code" style={{ color: "var(--emerald)" }}>
                    {f.remediation}
                  </div>
                </div>
              );
            })
          )}
        </div>
      )}
    </>
  );
}
