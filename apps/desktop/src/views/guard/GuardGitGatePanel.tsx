import { useEffect, useRef, useState } from "react";
import { GitCommitHorizontal, RefreshCw } from "lucide-react";
import { MacPopUpButton } from "../../components/ui/MacPopUpButton";
import { SegmentedControl } from "../../components/ui/SegmentedControl";
import type {
  MemoryGitHookStatus,
  PreCommitGateReport,
  StagedSecretsReport,
} from "../../types";
import { sevLabel, sevTone } from "../../utils";

interface GuardGitGatePanelProps {
  selectedWorkspace: string;
  onSelectWorkspace: (ws: string) => void;
  projectOptions: { value: string; label: string }[];
  onRunPreCommitGate: (projectPath: string) => Promise<PreCommitGateReport | null>;
  onScanStagedSecrets?: (
    projectPath: string,
    baseRef?: string
  ) => Promise<StagedSecretsReport | null>;
  onGetPreCommitHookStatus?: (projectPath: string) => Promise<MemoryGitHookStatus | null>;
  onTogglePreCommitHook?: (
    projectPath: string,
    currentlyInstalled: boolean
  ) => Promise<MemoryGitHookStatus | null>;
}

export function GuardGitGatePanel({
  selectedWorkspace,
  onSelectWorkspace,
  projectOptions,
  onRunPreCommitGate,
  onScanStagedSecrets,
  onGetPreCommitHookStatus,
  onTogglePreCommitHook,
}: GuardGitGatePanelProps) {
  const [gateReport, setGateReport] = useState<PreCommitGateReport | null>(null);
  const [diffScope, setDiffScope] = useState<"staged" | "HEAD~1" | "main">("staged");
  const [scopedSecretsReport, setScopedSecretsReport] = useState<StagedSecretsReport | null>(null);
  const [gateHookStatus, setGateHookStatus] = useState<MemoryGitHookStatus | null>(null);
  const [runningGate, setRunningGate] = useState(false);
  const [togglingGateHook, setTogglingGateHook] = useState(false);
  const [confirmUninstallGitHook, setConfirmUninstallGitHook] = useState(false);

  const workspaceRef = useRef(selectedWorkspace);
  workspaceRef.current = selectedWorkspace;
  const gateRunSeqRef = useRef(0);
  const scopedScanSeqRef = useRef(0);
  const hookSeqRef = useRef(0);

  useEffect(() => {
    gateRunSeqRef.current += 1;
    scopedScanSeqRef.current += 1;
    hookSeqRef.current += 1;
    setGateReport(null);
    setScopedSecretsReport(null);
    setGateHookStatus(null);
    setConfirmUninstallGitHook(false);
    setRunningGate(false);
    setTogglingGateHook(false);
    if (!selectedWorkspace || !onGetPreCommitHookStatus) return;
    let cancelled = false;
    const seq = ++hookSeqRef.current;
    onGetPreCommitHookStatus(selectedWorkspace)
      .then((st) => {
        if (!cancelled && hookSeqRef.current === seq) setGateHookStatus(st);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [selectedWorkspace, onGetPreCommitHookStatus]);

  return (
    <div>
      <div className="group-caption">Git 提交门禁</div>
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <GitCommitHorizontal size={14} style={{ color: "var(--accent)" }} />
            <strong style={{ fontSize: 13 }}>提交前密钥与投毒拦截</strong>
            {gateHookStatus && (
              <span className={`tag ${gateHookStatus.installed ? "emerald" : "muted"}`}>
                {gateHookStatus.installed ? "钩子已安装" : "钩子未安装"}
              </span>
            )}
            {gateReport && (
              <span className={`tag ${gateReport.passed ? "emerald" : "coral"}`}>
                {gateReport.passed ? "门禁通过" : `已拦截 · ${gateReport.blocked_reasons.length}`}
              </span>
            )}
            {scopedSecretsReport && (
              <span className={`tag ${scopedSecretsReport.findings.length === 0 ? "emerald" : "coral"}`}>
                {scopedSecretsReport.findings.length === 0
                  ? `差异无密钥 · ${scopedSecretsReport.scanned_files} 文件`
                  : `差异含风险 · ${scopedSecretsReport.findings.length}`}
              </span>
            )}
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
            <span className="muted" style={{ fontSize: 11.5 }}>对比范围</span>
            <SegmentedControl<"staged" | "HEAD~1" | "main">
              value={diffScope}
              onChange={async (next) => {
                setDiffScope(next);
                setScopedSecretsReport(null);
                if (selectedWorkspace && onScanStagedSecrets) {
                  const targetWs = selectedWorkspace;
                  const seq = ++scopedScanSeqRef.current;
                  const rep = await onScanStagedSecrets(
                    targetWs,
                    next === "staged" ? undefined : next
                  );
                  if (scopedScanSeqRef.current === seq && workspaceRef.current === targetWs && rep) {
                    setScopedSecretsReport(rep);
                  }
                }
              }}
              options={[
                { value: "staged", label: "暂存区" },
                { value: "HEAD~1", label: "近一次提交" },
                { value: "main", label: "主分支" },
              ]}
            />
            {projectOptions.length > 0 ? (
              <MacPopUpButton
                value={selectedWorkspace}
                options={projectOptions}
                onChange={(p) => {
                  onSelectWorkspace(p);
                  setGateReport(null);
                  setScopedSecretsReport(null);
                }}
              />
            ) : (
              <input
                className="mac-input mono"
                style={{ width: 200 }}
                placeholder="输入 Git 仓库路径"
                value={selectedWorkspace}
                onChange={(e) => {
                  onSelectWorkspace(e.target.value);
                  setGateReport(null);
                  setScopedSecretsReport(null);
                }}
              />
            )}
            {onTogglePreCommitHook &&
              (gateHookStatus?.installed ? (
                confirmUninstallGitHook ? (
                  <>
                    <button
                      type="button"
                      className="btn danger sm"
                      disabled={togglingGateHook || !selectedWorkspace}
                      onClick={async () => {
                        if (!selectedWorkspace) return;
                        const targetWs = selectedWorkspace;
                        const seq = ++hookSeqRef.current;
                        setTogglingGateHook(true);
                        try {
                          const next = await onTogglePreCommitHook(targetWs, true);
                          if (hookSeqRef.current === seq && workspaceRef.current === targetWs) {
                            if (next) setGateHookStatus(next);
                            setConfirmUninstallGitHook(false);
                          }
                        } finally {
                          if (hookSeqRef.current === seq) setTogglingGateHook(false);
                        }
                      }}
                    >
                      确认卸载
                    </button>
                    <button
                      type="button"
                      className="btn ghost sm"
                      onClick={() => setConfirmUninstallGitHook(false)}
                    >
                      取消
                    </button>
                  </>
                ) : (
                  <button
                    type="button"
                    className="btn danger sm"
                    disabled={togglingGateHook || !selectedWorkspace}
                    onClick={() => setConfirmUninstallGitHook(true)}
                  >
                    卸载钩子
                  </button>
                )
              ) : (
                <button
                  type="button"
                  className="btn sm"
                  disabled={togglingGateHook || !selectedWorkspace}
                  onClick={async () => {
                    if (!selectedWorkspace) return;
                    const targetWs = selectedWorkspace;
                    const seq = ++hookSeqRef.current;
                    setTogglingGateHook(true);
                    try {
                      const next = await onTogglePreCommitHook(targetWs, false);
                      if (hookSeqRef.current === seq && workspaceRef.current === targetWs && next) {
                        setGateHookStatus(next);
                      }
                    } finally {
                      if (hookSeqRef.current === seq) setTogglingGateHook(false);
                    }
                  }}
                >
                  安装钩子
                </button>
              ))}
            <button
              type="button"
              className="btn primary sm"
              disabled={runningGate || !selectedWorkspace}
              onClick={async () => {
                if (!selectedWorkspace) return;
                const targetWs = selectedWorkspace;
                const runSeq = ++gateRunSeqRef.current;
                const scopedSeq = ++scopedScanSeqRef.current;
                setRunningGate(true);
                try {
                  const [rep, scoped] = await Promise.all([
                    onRunPreCommitGate(targetWs),
                    onScanStagedSecrets
                      ? onScanStagedSecrets(
                          targetWs,
                          diffScope === "staged" ? undefined : diffScope
                        )
                      : Promise.resolve(null),
                  ]);
                  if (workspaceRef.current !== targetWs) return;
                  if (gateRunSeqRef.current === runSeq && rep) setGateReport(rep);
                  if (scopedScanSeqRef.current === scopedSeq && scoped) setScopedSecretsReport(scoped);
                } finally {
                  if (gateRunSeqRef.current === runSeq) setRunningGate(false);
                }
              }}
            >
              <RefreshCw size={12} className={runningGate ? "spin" : ""} />
              <span>
                {runningGate
                  ? "扫描中"
                  : diffScope === "staged"
                  ? "扫描暂存区"
                  : diffScope === "HEAD~1"
                  ? "扫描近一次提交"
                  : "扫描主分支差异"}
              </span>
            </button>
          </div>
        </div>

        {gateHookStatus?.hook_path && (
          <div className="muted mono truncate" style={{ fontSize: 11 }}>
            {gateHookStatus.hook_path}
            {gateReport ? ` · ${gateReport.latency_ms} ms` : ""}
          </div>
        )}

        {scopedSecretsReport && (diffScope !== "staged" || !gateReport) && scopedSecretsReport.findings.length > 0 && (
          <div className="inset-group" style={{ boxShadow: "none", borderColor: "var(--coral-border)" }}>
            {scopedSecretsReport.findings.map((sf, idx) => (
              <div key={`scoped-sf-${sf.file}-${sf.line}-${idx}`} className="list-row" style={{ gap: 10 }}>
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                    <span className={`tag ${sevTone(sf.severity)}`}>{sevLabel(sf.severity)}</span>
                    <strong style={{ fontSize: 12.5 }}>{sf.label}</strong>
                    <span className="mono muted" style={{ fontSize: 11 }}>
                      {sf.file}{sf.line > 0 ? `:${sf.line}` : ""}
                    </span>
                    <span className="mono muted" style={{ fontSize: 10.5 }}>{sf.rule_id}</span>
                  </div>
                  {sf.masked_preview && (
                    <div className="muted mono truncate" style={{ fontSize: 11, marginTop: 2 }}>
                      {sf.masked_preview}
                    </div>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}

        {gateReport && (
          <div className="inset-group" style={{ boxShadow: "none" }}>
            {gateReport.secret_findings.length === 0 &&
            gateReport.critical_trust_findings.length === 0 &&
            gateReport.broken_memory_refs.length === 0 ? (
              <div className="list-row" style={{ justifyContent: "center", color: "var(--emerald)", fontSize: 12 }}>
                当前暂存区未发现密钥泄露、仓库投毒或断链记忆引用
              </div>
            ) : (
              <>
                {gateReport.secret_findings.map((sf, idx) => (
                  <div key={`sf-${sf.file}-${sf.line}-${idx}`} className="list-row" style={{ gap: 10 }}>
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                        <span className={`tag ${sevTone(sf.severity)}`}>{sevLabel(sf.severity)}</span>
                        <strong style={{ fontSize: 12.5 }}>{sf.label}</strong>
                        <span className="mono muted" style={{ fontSize: 11 }}>
                          {sf.file}{sf.line > 0 ? `:${sf.line}` : ""}
                        </span>
                        <span className="mono muted" style={{ fontSize: 10.5 }}>{sf.rule_id}</span>
                      </div>
                      <div className="mono secondary truncate" style={{ fontSize: 11.5, marginTop: 3 }}>
                        {sf.masked_preview}
                      </div>
                    </div>
                  </div>
                ))}
                {gateReport.critical_trust_findings.map((tf, idx) => (
                  <div key={`tf-${tf.id}-${idx}`} className="list-row" style={{ gap: 10 }}>
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                        <span className="tag coral">仓库高危</span>
                        <strong style={{ fontSize: 12.5 }}>{tf.title}</strong>
                        <span className="mono muted" style={{ fontSize: 11 }}>{tf.file}</span>
                      </div>
                      <div className="secondary" style={{ fontSize: 11.5, marginTop: 3 }}>{tf.detail}</div>
                    </div>
                  </div>
                ))}
                {gateReport.broken_memory_refs.map((br, idx) => (
                  <div key={`br-${br.doc_path}-${idx}`} className="list-row" style={{ gap: 10 }}>
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                        <span className="tag amber">记忆断链</span>
                        <span className="mono" style={{ fontSize: 12 }}>{br.doc_path}</span>
                        <span className="mono muted" style={{ fontSize: 11 }}>{br.broken_target}</span>
                      </div>
                      <div className="secondary" style={{ fontSize: 11.5, marginTop: 3 }}>{br.reason}</div>
                    </div>
                  </div>
                ))}
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
