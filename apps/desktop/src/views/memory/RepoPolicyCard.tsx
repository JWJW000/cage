import { useEffect, useRef, useState } from "react";
import { ShieldAlert } from "lucide-react";
import { SegmentedControl } from "../../components/ui/SegmentedControl";
import type {
  PolicyCheckReport,
  ProjectMemoryDetail,
  RepoPolicyReport,
  RepoPolicySpec,
} from "../../types";

interface Props {
  selectedProjectPath: string;
  detail: ProjectMemoryDetail;
  onInspectRepoPolicy: (projectPath: string) => Promise<RepoPolicyReport | null>;
  onInitRepoPolicy?: (
    projectPath: string,
    preset: string,
    force?: boolean,
    autoTrust?: boolean
  ) => Promise<RepoPolicyReport | null>;
  onWriteRepoPolicy?: (
    projectPath: string,
    spec: RepoPolicySpec,
    force?: boolean,
    autoTrust?: boolean
  ) => Promise<RepoPolicyReport | null>;
  onTrustRepoPolicy?: (projectPath: string, force?: boolean) => Promise<RepoPolicyReport | null>;
  onRevokeRepoPolicy?: (projectPath: string) => Promise<RepoPolicyReport | null>;
  onCheckRepoPolicy?: (
    projectPath: string,
    cmd?: string,
    writePath?: string,
    mcpCall?: string
  ) => Promise<PolicyCheckReport | null>;
}

export function RepoPolicyCard({
  selectedProjectPath,
  detail,
  onInspectRepoPolicy,
  onInitRepoPolicy,
  onWriteRepoPolicy,
  onTrustRepoPolicy,
  onRevokeRepoPolicy,
  onCheckRepoPolicy,
}: Props) {
  const [policyReport, setPolicyReport] = useState<RepoPolicyReport | null>(null);
  const [policyLoading, setPolicyLoading] = useState(false);
  const [confirmRevokePolicy, setConfirmRevokePolicy] = useState(false);
  const [showCustomPolicyForm, setShowCustomPolicyForm] = useState(false);
  const [policySandboxDraft, setPolicySandboxDraft] = useState<string>("strict");
  const [policyEnvDraft, setPolicyEnvDraft] = useState<string>("scrub");
  const [policyProtectedDraft, setPolicyProtectedDraft] = useState<string>("infra/, migrations/");
  const [policyBlockedCmdDraft, setPolicyBlockedCmdDraft] = useState<string>("terraform destroy, kubectl delete");
  const [policyDailyBudgetDraft, setPolicyDailyBudgetDraft] = useState<string>("");
  const [policyMonthlyBudgetDraft, setPolicyMonthlyBudgetDraft] = useState<string>("");
  const [policyAllowedMcpDraft, setPolicyAllowedMcpDraft] = useState<string>("");
  const [policyMcpRulesDraft, setPolicyMcpRulesDraft] = useState<string>("");
  const [policySimCmd, setPolicySimCmd] = useState<string>("");
  const [policySimWrite, setPolicySimWrite] = useState<string>("");
  const [policySimMcp, setPolicySimMcp] = useState<string>("");
  const [policyCheckResult, setPolicyCheckResult] = useState<PolicyCheckReport | null>(null);
  const [checkingPolicy, setCheckingPolicy] = useState(false);
  const projectRef = useRef(detail.summary.path);
  projectRef.current = detail.summary.path;
  const policySeqRef = useRef(0);
  const policyCheckSeqRef = useRef(0);

  useEffect(() => {
    policySeqRef.current += 1;
    policyCheckSeqRef.current += 1;
    setPolicyLoading(false);
    setCheckingPolicy(false);
    setPolicyReport(null);
    setPolicyCheckResult(null);
    setConfirmRevokePolicy(false);
    setShowCustomPolicyForm(false);
    setPolicySandboxDraft("strict");
    setPolicyEnvDraft("scrub");
    setPolicyProtectedDraft("infra/, migrations/");
    setPolicyBlockedCmdDraft("terraform destroy, kubectl delete");
    setPolicyDailyBudgetDraft("");
    setPolicyMonthlyBudgetDraft("");
    setPolicyAllowedMcpDraft("");
    setPolicyMcpRulesDraft("");
    setPolicySimCmd("");
    setPolicySimWrite("");
    setPolicySimMcp("");
  }, [selectedProjectPath]);

  useEffect(() => {
    if (detail.summary.is_global) return;
    const targetPath = detail.summary.path;
    const seq = ++policySeqRef.current;
    let cancelled = false;
    setPolicyLoading(true);
    onInspectRepoPolicy(targetPath)
      .then((res) => {
        if (!cancelled && policySeqRef.current === seq && projectRef.current === targetPath && res) {
          setPolicyReport(res);
        }
      })
      .finally(() => {
        if (!cancelled && policySeqRef.current === seq) setPolicyLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [detail.summary.path, detail.summary.is_global, onInspectRepoPolicy]);

  return (
    <div>
      <div className="group-caption">仓级策略 · .cage.toml</div>
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <ShieldAlert size={14} style={{ color: "var(--indigo)" }} />
            <strong style={{ fontSize: 13 }}>信任门控仓级策略</strong>
            {policyReport && (
              <span
                className={`tag ${
                  policyReport.trust_state === "trusted"
                    ? "emerald"
                    : policyReport.trust_state === "tampered"
                    ? "coral"
                    : policyReport.trust_state === "untrusted"
                    ? "amber"
                    : "muted"
                }`}
              >
                {policyReport.trust_state === "trusted"
                  ? "已信任"
                  : policyReport.trust_state === "tampered"
                  ? "内容已变更"
                  : policyReport.trust_state === "untrusted"
                  ? "未信任 · 仅收紧生效"
                  : "未配置"}
              </span>
            )}
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
            {policyReport?.exists &&
              policyReport.trust_state !== "trusted" &&
              onTrustRepoPolicy && (
                <button
                  type="button"
                  className="btn primary sm"
                  disabled={policyLoading}
                  onClick={async () => {
                    const targetPath = detail.summary.path;
                    const seq = ++policySeqRef.current;
                    setPolicyLoading(true);
                    try {
                      const res = await onTrustRepoPolicy(
                        targetPath,
                        (policyReport.high_risk_relaxations?.length ?? 0) > 0
                      );
                      if (policySeqRef.current === seq && projectRef.current === targetPath && res) {
                        setPolicyReport(res);
                      }
                    } finally {
                      if (policySeqRef.current === seq) setPolicyLoading(false);
                    }
                  }}
                >
                  {(policyReport.high_risk_relaxations?.length ?? 0) > 0
                    ? "确认高危并信任"
                    : "信任此策略"}
                </button>
              )}
            {policyReport?.trust_state === "trusted" &&
              onRevokeRepoPolicy &&
              (confirmRevokePolicy ? (
                <>
                  <button
                    type="button"
                    className="btn danger sm"
                    disabled={policyLoading}
                    onClick={async () => {
                      const targetPath = detail.summary.path;
                      const seq = ++policySeqRef.current;
                      setPolicyLoading(true);
                      try {
                        const res = await onRevokeRepoPolicy(targetPath);
                        if (policySeqRef.current === seq && projectRef.current === targetPath) {
                          if (res) setPolicyReport(res);
                          setConfirmRevokePolicy(false);
                        }
                      } finally {
                        if (policySeqRef.current === seq) setPolicyLoading(false);
                      }
                    }}
                  >
                    确认撤销
                  </button>
                  <button
                    type="button"
                    className="btn ghost sm"
                    onClick={() => setConfirmRevokePolicy(false)}
                  >
                    取消
                  </button>
                </>
              ) : (
                <button
                  type="button"
                  className="btn danger sm"
                  disabled={policyLoading}
                  onClick={() => setConfirmRevokePolicy(true)}
                >
                  撤销信任
                </button>
              ))}
            {policyReport?.exists && onWriteRepoPolicy && (
              <button
                type="button"
                className="btn ghost sm"
                disabled={policyLoading}
                onClick={() => {
                  if (!showCustomPolicyForm && policyReport.raw_policy) {
                    const raw = policyReport.raw_policy;
                    setPolicySandboxDraft(raw.sandbox_profile ?? "strict");
                    setPolicyEnvDraft(raw.env_policy ?? "scrub");
                    setPolicyProtectedDraft(raw.protected_write_paths.join("\n"));
                    setPolicyBlockedCmdDraft(raw.blocked_command_patterns.join("\n"));
                    setPolicyAllowedMcpDraft(raw.allowed_mcp_servers.join(", "));
                    setPolicyMcpRulesDraft((raw.mcp_tool_rules ?? []).join("\n"));
                    setPolicyDailyBudgetDraft(
                      raw.daily_budget_usd != null ? String(raw.daily_budget_usd) : ""
                    );
                    setPolicyMonthlyBudgetDraft(
                      raw.monthly_budget_usd != null ? String(raw.monthly_budget_usd) : ""
                    );
                  }
                  setShowCustomPolicyForm((v) => !v);
                }}
              >
                {showCustomPolicyForm ? "收起编辑" : "编辑策略"}
              </button>
            )}
            <button
              type="button"
              className="btn sm"
              disabled={policyLoading}
              onClick={async () => {
                const targetPath = detail.summary.path;
                const seq = ++policySeqRef.current;
                setPolicyLoading(true);
                try {
                  const res = await onInspectRepoPolicy(targetPath);
                  if (policySeqRef.current === seq && projectRef.current === targetPath && res) {
                    setPolicyReport(res);
                  }
                } finally {
                  if (policySeqRef.current === seq) setPolicyLoading(false);
                }
              }}
            >
              {policyLoading ? "检测中" : "刷新策略"}
            </button>
          </div>
        </div>

        {policyReport && !policyReport.exists && (
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <div className="muted" style={{ fontSize: 12 }}>
              仓库根目录未配置 .cage.toml，可选择预设一键创建并信任
            </div>
            {onInitRepoPolicy && (
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                {[
                  { id: "strict", label: "创建严格模板" },
                  { id: "balanced", label: "创建均衡模板" },
                  { id: "review", label: "创建只读模板" },
                ].map((tpl) => (
                  <button
                    key={tpl.id}
                    type="button"
                    className={`btn sm ${tpl.id === "strict" ? "primary" : ""}`}
                    disabled={policyLoading}
                    onClick={async () => {
                      const targetPath = detail.summary.path;
                      const seq = ++policySeqRef.current;
                      setPolicyLoading(true);
                      try {
                        const res = await onInitRepoPolicy(
                          targetPath,
                          tpl.id,
                          false,
                          true
                        );
                        if (policySeqRef.current === seq && projectRef.current === targetPath && res) {
                          setPolicyReport(res);
                        }
                      } finally {
                        if (policySeqRef.current === seq) setPolicyLoading(false);
                      }
                    }}
                  >
                    {tpl.label}
                  </button>
                ))}
                {onWriteRepoPolicy && (
                  <button
                    type="button"
                    className="btn ghost sm"
                    onClick={() => setShowCustomPolicyForm((v) => !v)}
                  >
                    {showCustomPolicyForm ? "收起自定义" : "自定义配置"}
                  </button>
                )}
              </div>
            )}
          </div>
        )}

        {showCustomPolicyForm && onWriteRepoPolicy && (
          <div
            style={{
              display: "flex",
              flexDirection: "column",
              gap: 8,
              padding: "10px 12px",
              borderRadius: 8,
              background: "var(--bg-well)",
              border: "1px solid var(--border-subtle)",
            }}
          >
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
              <span className="muted" style={{ fontSize: 11.5 }}>沙箱档位</span>
              <SegmentedControl<string>
                value={policySandboxDraft}
                onChange={setPolicySandboxDraft}
                options={[
                  { value: "workspace", label: "工作区" },
                  { value: "strict", label: "严格模式" },
                  { value: "offline", label: "断网隔离" },
                  { value: "review", label: "只读审查" },
                ]}
              />
              <span className="muted" style={{ fontSize: 11.5 }}>环境变量</span>
              <SegmentedControl<string>
                value={policyEnvDraft}
                onChange={setPolicyEnvDraft}
                options={[
                  { value: "scrub", label: "剥离密钥" },
                  { value: "inherit", label: "继承" },
                ]}
              />
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr) minmax(0, 1fr)", gap: 6 }}>
              <textarea
                rows={2}
                className="mac-input mono"
                style={{ resize: "vertical", minHeight: 52, lineHeight: 1.45 }}
                placeholder="保护写入路径 · 每行一条"
                value={policyProtectedDraft}
                onChange={(e) => setPolicyProtectedDraft(e.target.value)}
              />
              <textarea
                rows={2}
                className="mac-input mono"
                style={{ resize: "vertical", minHeight: 52, lineHeight: 1.45 }}
                placeholder="拦截命令正则 · 每行一条"
                value={policyBlockedCmdDraft}
                onChange={(e) => setPolicyBlockedCmdDraft(e.target.value)}
              />
              <input
                className="mac-input mono"
                placeholder="允许的 MCP 服务 · 逗号分隔"
                value={policyAllowedMcpDraft}
                onChange={(e) => setPolicyAllowedMcpDraft(e.target.value)}
              />
              <textarea
                rows={2}
                className="mac-input mono"
                style={{ resize: "vertical", minHeight: 52, lineHeight: 1.45 }}
                placeholder="MCP 工具防火墙规则 · 每行一条"
                value={policyMcpRulesDraft}
                onChange={(e) => setPolicyMcpRulesDraft(e.target.value)}
              />
            </div>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
              <input
                type="number"
                step="1"
                className="mac-input mono"
                style={{ width: 130 }}
                placeholder="日预算上限 $"
                value={policyDailyBudgetDraft}
                onChange={(e) => setPolicyDailyBudgetDraft(e.target.value)}
              />
              <input
                type="number"
                step="1"
                className="mac-input mono"
                style={{ width: 130 }}
                placeholder="月预算上限 $"
                value={policyMonthlyBudgetDraft}
                onChange={(e) => setPolicyMonthlyBudgetDraft(e.target.value)}
              />
              <button
                type="button"
                className="btn primary sm"
                disabled={policyLoading}
                onClick={async () => {
                  const targetPath = detail.summary.path;
                  const seq = ++policySeqRef.current;
                  setPolicyLoading(true);
                  try {
                    const parseCommaList = (s: string) =>
                      s
                        .split(/[,\r\n]+/)
                        .map((x) => x.trim())
                        .filter(Boolean);
                    const parseLines = (s: string) =>
                      s
                        .split(/\r?\n/)
                        .map((x) => x.trim())
                        .filter(Boolean);
                    const parseOptNum = (s: string) => {
                      const n = Number(s.trim());
                      return s.trim() && Number.isFinite(n) && n > 0 ? n : null;
                    };
                    const parsedAllowedMcp = parseCommaList(policyAllowedMcpDraft);
                    const preserveDenyAllMcp =
                      Boolean(policyReport?.raw_policy?.allowed_mcp_servers_enforced) &&
                      (policyReport?.raw_policy?.allowed_mcp_servers?.length ?? 0) === 0;
                    const res = await onWriteRepoPolicy(
                      targetPath,
                      {
                        sandbox_profile: policySandboxDraft,
                        env_policy: policyEnvDraft,
                        protected_write_paths: parseLines(policyProtectedDraft),
                        allowed_write_paths:
                          policyReport?.raw_policy?.allowed_write_paths ?? [],
                        pass_env: policyReport?.raw_policy?.pass_env ?? [],
                        blocked_command_patterns: parseLines(policyBlockedCmdDraft),
                        allowed_mcp_servers: parsedAllowedMcp,
                        allowed_mcp_servers_enforced:
                          parsedAllowedMcp.length > 0 || preserveDenyAllMcp,
                        mcp_tool_rules: parseLines(policyMcpRulesDraft),
                        daily_budget_usd: parseOptNum(policyDailyBudgetDraft),
                        monthly_budget_usd: parseOptNum(policyMonthlyBudgetDraft),
                      },
                      Boolean(policyReport?.exists),
                      true
                    );
                    if (policySeqRef.current === seq && projectRef.current === targetPath && res) {
                      setPolicyReport(res);
                      setShowCustomPolicyForm(false);
                    }
                  } finally {
                    if (policySeqRef.current === seq) setPolicyLoading(false);
                  }
                }}
              >
                {policyReport?.exists ? "保存并重新信任" : "写入并信任 .cage.toml"}
              </button>
            </div>
          </div>
        )}

        {onCheckRepoPolicy && (
          <div
            style={{
              display: "flex",
              flexDirection: "column",
              gap: 8,
              paddingTop: 8,
              borderTop: "1px solid var(--hairline)",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
              <strong style={{ fontSize: 12 }}>策略模拟验证</strong>
              {policyCheckResult && (
                <span
                  className={`tag ${
                    policyCheckResult.overall_decision === "block"
                      ? "coral"
                      : policyCheckResult.overall_decision === "approve" ||
                        policyCheckResult.overall_decision === "warn"
                      ? "amber"
                      : "emerald"
                  }`}
                >
                  {policyCheckResult.overall_decision === "block"
                    ? "已拦截"
                    : policyCheckResult.overall_decision === "approve"
                    ? "需审批"
                    : policyCheckResult.overall_decision === "warn"
                    ? "告警"
                    : "允许"}
                </span>
              )}
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr) minmax(0, 1fr) minmax(0, 1fr) auto", gap: 6 }}>
              <input
                className="mac-input mono"
                placeholder="命令，如 rm -rf /"
                value={policySimCmd}
                onChange={(e) => setPolicySimCmd(e.target.value)}
              />
              <input
                className="mac-input mono"
                placeholder="写入路径，如 .env"
                value={policySimWrite}
                onChange={(e) => setPolicySimWrite(e.target.value)}
              />
              <input
                className="mac-input mono"
                placeholder="MCP 调用，如 fs::write_file"
                value={policySimMcp}
                onChange={(e) => setPolicySimMcp(e.target.value)}
              />
              <button
                type="button"
                className="btn sm"
                disabled={
                  checkingPolicy ||
                  (!policySimCmd.trim() && !policySimWrite.trim() && !policySimMcp.trim())
                }
                onClick={async () => {
                  const targetPath = detail.summary.path;
                  const seq = ++policyCheckSeqRef.current;
                  setCheckingPolicy(true);
                  try {
                    const rep = await onCheckRepoPolicy(
                      targetPath,
                      policySimCmd.trim() || undefined,
                      policySimWrite.trim() || undefined,
                      policySimMcp.trim() || undefined
                    );
                    if (
                      policyCheckSeqRef.current === seq &&
                      projectRef.current === targetPath &&
                      rep
                    ) {
                      setPolicyCheckResult(rep);
                    }
                  } finally {
                    if (policyCheckSeqRef.current === seq) setCheckingPolicy(false);
                  }
                }}
              >
                {checkingPolicy ? "验证中..." : "模拟验证"}
              </button>
            </div>
            {policyCheckResult && policyCheckResult.checks.length > 0 && (
              <div className="inset-group" style={{ boxShadow: "none" }}>
                {policyCheckResult.checks.map((c, idx) => (
                  <div key={`${c.kind}-${idx}`} className="list-row" style={{ gap: 8, padding: "6px 10px" }}>
                    <span
                      className={`tag ${
                        c.decision === "block"
                          ? "coral"
                          : c.decision === "approve" || c.decision === "warn"
                          ? "amber"
                          : "emerald"
                      }`}
                    >
                      {c.decision === "block"
                        ? "拦截"
                        : c.decision === "approve"
                        ? "审批"
                        : c.decision === "warn"
                        ? "告警"
                        : "放行"}
                    </span>
                    <span className="mono" style={{ fontSize: 11.5, fontWeight: 600 }}>
                      {c.target}
                    </span>
                    <span className="secondary" style={{ fontSize: 11.5, flex: 1 }}>
                      {c.reason}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {policyReport && policyReport.exists && (
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {policyReport.parse_error && (
              <div className="kv-code" style={{ color: "var(--coral)", borderColor: "var(--coral-border)" }}>
                {policyReport.parse_error}
              </div>
            )}
            {policyReport.applied_tightenings.length > 0 && (
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                {policyReport.applied_tightenings.map((item, i) => (
                  <span key={`tight-${i}`} className="tag emerald">{item}</span>
                ))}
              </div>
            )}
            {policyReport.ignored_relaxations.length > 0 && (
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                {policyReport.ignored_relaxations.map((item, i) => (
                  <span key={`relax-${i}`} className="tag amber">{item}</span>
                ))}
              </div>
            )}
            {(policyReport.high_risk_relaxations?.length ?? 0) > 0 && (
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                {policyReport.high_risk_relaxations!.map((item, i) => (
                  <span key={`highrisk-${i}`} className="tag coral">{item}</span>
                ))}
              </div>
            )}
            {policyReport.trust_state !== "trusted" &&
              policyReport.raw_policy &&
              (policyReport.raw_policy.allowed_write_paths.length > 0 ||
                policyReport.raw_policy.pass_env.length > 0) && (
                <div className="kv-code mono" style={{ fontSize: 11 }}>
                  {policyReport.raw_policy.allowed_write_paths.length > 0 && (
                    <div>
                      待授权写入路径 · {policyReport.raw_policy.allowed_write_paths.join(", ")}
                    </div>
                  )}
                  {policyReport.raw_policy.pass_env.length > 0 && (
                    <div>
                      待授权环境变量 · {policyReport.raw_policy.pass_env.join(", ")}
                    </div>
                  )}
                </div>
              )}
          </div>
        )}
      </div>
    </div>
  );
}
