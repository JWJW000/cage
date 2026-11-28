import { useCallback, useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  Activity,
  DollarSign,
  KeyRound,
  Plug,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
} from "lucide-react";
import type {
  CostReport,
  GuardVerdict,
  HookInstallResult,
  KillResult,
  LicenseState,
  ManagedMcpServer,
  McpActionResult,
  PortEntry,
  StatusSnapshot,
} from "./types";

type ViewId = "overview" | "ports" | "cost" | "security" | "guard";

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

function fmtBytes(bytes: number): string {
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(1)} GB`;
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  if (bytes >= 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${bytes} B`;
}

function fmtTokens(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return String(n);
}

function fmtUsd(v: number): string {
  if (v === 0 || v >= 0.01) return `$${v.toFixed(2)}`;
  return `$${v.toFixed(4)}`;
}

function severityPillClass(sev: string): string {
  if (sev === "critical" || sev === "high") return "red";
  if (sev === "medium") return "amber";
  if (sev === "low") return "cyan";
  return "muted";
}

export default function App() {
  const [view, setView] = useState<ViewId>("overview");
  const [loading, setLoading] = useState(false);
  const [status, setStatus] = useState<StatusSnapshot | null>(null);
  const [mcpList, setMcpList] = useState<ManagedMcpServer[]>([]);
  const [license, setLicense] = useState<LicenseState | null>(null);
  const [costWindow, setCostWindow] = useState<number | null>(30);
  const [customCost, setCustomCost] = useState<CostReport | null>(null);

  const [showAllPorts, setShowAllPorts] = useState(false);
  const [portQuery, setPortQuery] = useState("");
  const [confirmPort, setConfirmPort] = useState<number | null>(null);

  const [guardInput, setGuardInput] = useState("rm -rf ~/.ssh");
  const [guardVerdict, setGuardVerdict] = useState<GuardVerdict | null>(null);

  const [licenseInput, setLicenseInput] = useState("");
  const [toast, setToast] = useState<string | null>(null);

  const inTauri = useMemo(() => isTauriRuntime(), []);

  const refreshAll = useCallback(async () => {
    if (!inTauri) return;
    setLoading(true);
    try {
      const [snap, mcps, lic] = await Promise.all([
        invoke<StatusSnapshot>("get_status"),
        invoke<ManagedMcpServer[]>("get_mcp_servers"),
        invoke<LicenseState>("get_license"),
      ]);
      setStatus(snap);
      setMcpList(mcps);
      setLicense(lic);
      setCustomCost(snap.cost_30d);
    } catch (e) {
      setToast(`Failed to refresh telemetry: ${String(e)}`);
    } finally {
      setLoading(false);
    }
  }, [inTauri]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const handleCostWindow = async (days: number | null) => {
    setCostWindow(days);
    if (!inTauri) return;
    try {
      const report = await invoke<CostReport>("get_cost", { days });
      setCustomCost(report);
    } catch (e) {
      setToast(`Cost query failed: ${String(e)}`);
    }
  };

  const handleKillPort = async (port: number, dryRun: boolean) => {
    if (!inTauri) return;
    try {
      const res = await invoke<KillResult>("release_port", {
        port,
        dryRun,
        force: false,
      });
      setToast(res.message);
      setConfirmPort(null);
      if (!dryRun) {
        await refreshAll();
      }
    } catch (e) {
      setToast(`Port release blocked/failed: ${String(e)}`);
      setConfirmPort(null);
    }
  };

  const handleToggleMcp = async (srv: ManagedMcpServer, dryRun: boolean) => {
    if (!inTauri) return;
    try {
      const res = await invoke<McpActionResult>("set_mcp_enabled", {
        sourceId: srv.source_id,
        name: srv.name,
        enabled: !srv.enabled,
        dryRun,
      });
      setToast(res.message);
      if (!dryRun) {
        await refreshAll();
      }
    } catch (e) {
      setToast(`MCP toggle error: ${String(e)}`);
    }
  };

  const handleCheckCommand = async () => {
    if (!inTauri || !guardInput.trim()) return;
    try {
      const verdict = await invoke<GuardVerdict>("check_guard_command", {
        command: guardInput,
      });
      setGuardVerdict(verdict);
    } catch (e) {
      setToast(`Guard check failed: ${String(e)}`);
    }
  };

  const handleInstallGuard = async (dryRun: boolean) => {
    if (!inTauri) return;
    try {
      const res = await invoke<HookInstallResult>("install_guard", { dryRun });
      setToast(res.message);
      if (!dryRun) {
        await refreshAll();
      }
    } catch (e) {
      setToast(`Guard install error: ${String(e)}`);
    }
  };

  const handleActivateLicense = async () => {
    if (!inTauri || !licenseInput.trim()) return;
    try {
      const lic = await invoke<LicenseState>("activate_license_key", {
        key: licenseInput.trim(),
      });
      setLicense(lic);
      setLicenseInput("");
      setToast(lic.message);
    } catch (e) {
      setToast(String(e));
    }
  };

  const handleDeactivateLicense = async () => {
    if (!inTauri) return;
    const lic = await invoke<LicenseState>("clear_license_key");
    setLicense(lic);
    setToast("License deactivated on this device.");
  };

  const visiblePorts: PortEntry[] = useMemo(() => {
    if (!status) return [];
    const q = portQuery.trim().toLowerCase();
    return status.ports.filter((p) => {
      if (!showAllPorts && !p.is_dev) return false;
      if (!q) return true;
      return (
        String(p.port).includes(q) ||
        p.framework.toLowerCase().includes(q) ||
        p.process_name.toLowerCase().includes(q) ||
        (p.git_repo ?? "").toLowerCase().includes(q)
      );
    });
  }, [status, showAllPorts, portQuery]);

  const activeCost = customCost ?? status?.cost_30d ?? null;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">
            <Shield size={16} />
          </div>
          <div>
            <div className="brand-title">Cage</div>
            <div className="brand-sub">Runtime Guardian</div>
          </div>
        </div>

        <nav className="nav">
          <button
            className={`nav-btn ${view === "overview" ? "active" : ""}`}
            onClick={() => setView("overview")}
          >
            <span className="nav-left">
              <Activity size={15} /> Overview
            </span>
          </button>
          <button
            className={`nav-btn ${view === "ports" ? "active" : ""}`}
            onClick={() => setView("ports")}
          >
            <span className="nav-left">
              <Terminal size={15} /> Dev Ports
            </span>
            <span className="badge-count">{status?.dev_port_count ?? 0}</span>
          </button>
          <button
            className={`nav-btn ${view === "cost" ? "active" : ""}`}
            onClick={() => setView("cost")}
          >
            <span className="nav-left">
              <DollarSign size={15} /> AI Cost
            </span>
            <span className="badge-count">
              {status ? fmtUsd(status.cost_30d.total.cost_usd) : "$0"}
            </span>
          </button>
          <button
            className={`nav-btn ${view === "security" ? "active" : ""}`}
            onClick={() => setView("security")}
          >
            <span className="nav-left">
              <Plug size={15} /> MCP & Audit
            </span>
            <span className="badge-count">{status?.audit.grade ?? "-"}</span>
          </button>
          <button
            className={`nav-btn ${view === "guard" ? "active" : ""}`}
            onClick={() => setView("guard")}
          >
            <span className="nav-left">
              <ShieldAlert size={15} /> Guard & Pro
            </span>
          </button>
        </nav>

        <div className="sidebar-footer">
          <button
            className={`plan-pill ${license?.active ? "pro" : ""}`}
            onClick={() => setView("guard")}
          >
            <span style={{ display: "flex", alignItems: "center", gap: 6 }}>
              <KeyRound size={13} />
              {license?.active ? "Cage Pro Active" : "Free Preview"}
            </span>
            <span className="mono" style={{ fontSize: 11 }}>
              {license?.active ? "PRO" : "$9"}
            </span>
          </button>
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <h1>
            {view === "overview" && "Runtime Overview"}
            {view === "ports" && "Listening Dev Ports & Processes"}
            {view === "cost" && "Offline AI Coding Spend"}
            {view === "security" && "MCP Controls & Runtime Security Audit"}
            {view === "guard" && "Active Guardrail & Pro License"}
          </h1>
          <div className="topbar-meta">
            <span>Zero Telemetry · 100% Local</span>
            <button className="btn" onClick={() => void refreshAll()} disabled={loading || !inTauri}>
              <RefreshCw size={13} /> {loading ? "Scanning..." : "Refresh"}
            </button>
          </div>
        </header>

        <div className="content">
          {!inTauri && (
            <div className="toast">
              <span>
                Browser preview mode detected. Launch via Tauri (<code>cargo tauri dev</code> or the
                compiled macOS <code>Cage.app</code>) to query live ports, Claude/Codex logs, and MCP configs.
              </span>
            </div>
          )}

          {toast && (
            <div className="toast">
              <span>{toast}</span>
              <button className="btn" onClick={() => setToast(null)}>
                Dismiss
              </button>
            </div>
          )}

          {inTauri && !status && (
            <div className="card" style={{ padding: 28, textAlign: "center" }}>
              <div style={{ fontSize: 14, fontWeight: 600, marginBottom: 6 }}>
                Scanning local runtime, dev ports & AI logs...
              </div>
              <div className="muted">100% offline · zero telemetry</div>
            </div>
          )}

          {view === "overview" && status && (
            <>
              <section className="kpi-grid">
                <div className="card">
                  <div className="kpi-label">
                    <span>Dev Ports</span>
                    <Terminal size={13} />
                  </div>
                  <div className="kpi-value mono">{status.dev_port_count}</div>
                  <div className="kpi-sub">
                    {status.ports.length} total listeners · {fmtBytes(status.total_dev_memory_bytes)} RAM
                  </div>
                </div>
                <div className="card">
                  <div className="kpi-label">
                    <span>30d AI Spend</span>
                    <DollarSign size={13} />
                  </div>
                  <div className="kpi-value mono" style={{ color: "var(--amber)" }}>
                    {fmtUsd(status.cost_30d.total.cost_usd)}
                  </div>
                  <div className="kpi-sub">
                    Saved {fmtUsd(status.cost_30d.total.cache_savings_usd)} via prompt cache
                  </div>
                </div>
                <div className="card">
                  <div className="kpi-label">
                    <span>Security Grade</span>
                    <ShieldCheck size={13} />
                  </div>
                  <div
                    className="kpi-value mono"
                    style={{
                      color:
                        status.audit.score >= 85
                          ? "var(--green)"
                          : status.audit.score >= 70
                          ? "var(--amber)"
                          : "var(--red)",
                    }}
                  >
                    {status.audit.grade} · {status.audit.score}/100
                  </div>
                  <div className="kpi-sub">
                    {status.audit.findings.length} finding(s) · {mcpList.length} MCP server(s)
                  </div>
                </div>
                <div className="card">
                  <div className="kpi-label">
                    <span>PreToolUse Guard</span>
                    <ShieldAlert size={13} />
                  </div>
                  <div
                    className="kpi-value"
                    style={{
                      fontSize: 18,
                      color: status.guard_installed ? "var(--green)" : "var(--amber)",
                    }}
                  >
                    {status.guard_installed ? "ARMED" : "NOT ARMED"}
                  </div>
                  <div className="kpi-sub">
                    {status.guard_installed
                      ? "Blocking rm -rf / DROP / volumeDelete"
                      : "Enable in Guard tab (zero kernel ext)"}
                  </div>
                </div>
              </section>

              <section className="two-col">
                <div className="card">
                  <div className="section-header">
                    <span className="section-title">Recent Daily AI Spend (30d)</span>
                    <button className="btn" onClick={() => setView("cost")}>
                      Full Breakdown
                    </button>
                  </div>
                  <DailySpendChart rows={status.cost_30d.by_day.slice(-14)} />
                </div>

                <div className="card">
                  <div className="section-header">
                    <span className="section-title">Top Security Findings</span>
                    <button className="btn" onClick={() => setView("security")}>
                      Inspect All
                    </button>
                  </div>
                  {status.audit.findings.length === 0 ? (
                    <p className="muted">No security issues detected on this machine.</p>
                  ) : (
                    status.audit.findings.slice(0, 4).map((f, idx) => (
                      <div className="finding-item" key={`${f.id}-${idx}`}>
                        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                          <span className={`pill ${severityPillClass(f.severity)}`}>
                            {f.severity.toUpperCase()}
                          </span>
                          <strong>{f.title}</strong>
                        </div>
                        <div className="muted mono" style={{ fontSize: 11.5 }}>
                          {f.target}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </section>
            </>
          )}

          {view === "ports" && (
            <div className="card">
              <div className="section-header">
                <div style={{ display: "flex", gap: 8, flex: 1, maxWidth: 420 }}>
                  <input
                    className="input"
                    placeholder="Filter by port, framework, process, or git repo..."
                    value={portQuery}
                    onChange={(e) => setPortQuery(e.target.value)}
                  />
                </div>
                <div style={{ display: "flex", gap: 8 }}>
                  <button
                    className={`btn ${!showAllPorts ? "primary" : ""}`}
                    onClick={() => setShowAllPorts(false)}
                  >
                    Dev Only
                  </button>
                  <button
                    className={`btn ${showAllPorts ? "primary" : ""}`}
                    onClick={() => setShowAllPorts(true)}
                  >
                    All ({status?.ports.length ?? 0})
                  </button>
                </div>
              </div>

              <table className="table">
                <thead>
                  <tr>
                    <th>Port</th>
                    <th>Framework</th>
                    <th>Process</th>
                    <th>PID</th>
                    <th>RAM</th>
                    <th>Repo / Dir</th>
                    <th style={{ textAlign: "right" }}>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {visiblePorts.map((p) => (
                    <tr key={`${p.port}-${p.pid}`}>
                      <td className="mono" style={{ color: "var(--accent)", fontWeight: 700 }}>
                        :{p.port}
                      </td>
                      <td>
                        <span className={`pill ${p.is_dev ? "cyan" : "muted"}`}>{p.framework}</span>
                      </td>
                      <td className="mono">{p.process_name}</td>
                      <td className="mono muted">{p.pid}</td>
                      <td className="mono">{fmtBytes(p.memory_bytes)}</td>
                      <td className="muted truncate" style={{ maxWidth: 200 }}>
                        {p.git_repo ? `git:${p.git_repo}` : p.cwd ?? "-"}
                      </td>
                      <td style={{ textAlign: "right" }}>
                        {confirmPort === p.port ? (
                          <span style={{ display: "inline-flex", gap: 6 }}>
                            <button
                              className="btn danger"
                              onClick={() => void handleKillPort(p.port, false)}
                            >
                              Confirm SIGTERM
                            </button>
                            <button className="btn" onClick={() => setConfirmPort(null)}>
                              Cancel
                            </button>
                          </span>
                        ) : (
                          <button
                            className="btn danger"
                            onClick={() => setConfirmPort(p.port)}
                            title="Safely free this port"
                          >
                            <Trash2 size={12} /> Free
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                  {visiblePorts.length === 0 && (
                    <tr>
                      <td colSpan={7} className="muted" style={{ textAlign: "center", padding: 24 }}>
                        No matching listening ports.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          )}

          {view === "cost" && activeCost && (
            <>
              <div className="section-header" style={{ marginBottom: 0 }}>
                <div style={{ display: "flex", gap: 8 }}>
                  {[
                    { label: "7 Days", days: 7 },
                    { label: "30 Days", days: 30 },
                    { label: "All Time", days: null },
                  ].map((opt) => (
                    <button
                      key={opt.label}
                      className={`btn ${costWindow === opt.days ? "primary" : ""}`}
                      onClick={() => void handleCostWindow(opt.days)}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
                <span className="muted mono">
                  {activeCost.files_scanned} local session logs · {activeCost.total.turns} turns
                </span>
              </div>

              <div className="two-col">
                <div className="card">
                  <div className="section-header">
                    <span className="section-title">Daily Spend</span>
                    <span className="pill green">
                      Cache Saved {fmtUsd(activeCost.total.cache_savings_usd)}
                    </span>
                  </div>
                  <DailySpendChart rows={activeCost.by_day.slice(-16)} />
                </div>

                <div className="card">
                  <div className="section-header">
                    <span className="section-title">Spend by Project</span>
                    <span className="mono" style={{ color: "var(--amber)", fontWeight: 700 }}>
                      {fmtUsd(activeCost.total.cost_usd)}
                    </span>
                  </div>
                  {activeCost.by_project.slice(0, 8).map((proj) => {
                    const max = Math.max(
                      0.0001,
                      ...activeCost.by_project.map((x) => x.usage.cost_usd)
                    );
                    const pct = Math.max(2, (proj.usage.cost_usd / max) * 100);
                    return (
                      <div className="bar-row" key={proj.project}>
                        <span className="truncate mono" title={proj.project}>
                          {proj.project}
                        </span>
                        <div className="bar-track">
                          <div className="bar-fill" style={{ width: `${pct}%` }} />
                        </div>
                        <span className="mono" style={{ textAlign: "right" }}>
                          {fmtUsd(proj.usage.cost_usd)}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>

              <div className="card">
                <div className="section-header">
                  <span className="section-title">Model Breakdown</span>
                </div>
                <table className="table">
                  <thead>
                    <tr>
                      <th>Source</th>
                      <th>Model</th>
                      <th>Turns</th>
                      <th>Input + Out</th>
                      <th>Cache Read</th>
                      <th style={{ textAlign: "right" }}>Est. USD</th>
                    </tr>
                  </thead>
                  <tbody>
                    {activeCost.by_model.map((m) => (
                      <tr key={`${m.source}-${m.model}`}>
                        <td className="muted">{m.source}</td>
                        <td className="mono">
                          {m.model}
                          {m.estimated_pricing ? "*" : ""}
                        </td>
                        <td className="mono">{m.usage.turns}</td>
                        <td className="mono">
                          {fmtTokens(m.usage.input_tokens + m.usage.output_tokens)}
                        </td>
                        <td className="mono" style={{ color: "var(--accent)" }}>
                          {fmtTokens(m.usage.cache_read_tokens)}
                        </td>
                        <td className="mono" style={{ textAlign: "right", color: "var(--amber)" }}>
                          {fmtUsd(m.usage.cost_usd)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}

          {view === "security" && status && (
            <div className="two-col">
              <div className="card">
                <div className="section-header">
                  <span className="section-title">
                    Managed MCP Servers ({mcpList.length})
                  </span>
                  <span className="muted" style={{ fontSize: 11.5 }}>
                    Disable unused MCPs to save context tokens
                  </span>
                </div>
                {mcpList.length === 0 ? (
                  <p className="muted">No local MCP configs discovered.</p>
                ) : (
                  mcpList.map((srv) => (
                    <div className="switch-row" key={`${srv.source_id}-${srv.name}`}>
                      <div style={{ minWidth: 0 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                          <span className={`pill ${srv.enabled ? "green" : "muted"}`}>
                            {srv.enabled ? "ON" : "OFF"}
                          </span>
                          <strong>{srv.name}</strong>
                          <span className="muted" style={{ fontSize: 11.5 }}>
                            {srv.source} · {srv.transport}
                          </span>
                        </div>
                        <div className="muted mono truncate" style={{ fontSize: 11, marginTop: 4 }}>
                          {srv.command_or_url}
                        </div>
                        {srv.risk_flags.length > 0 && (
                          <div style={{ marginTop: 4, display: "flex", gap: 6 }}>
                            {srv.risk_flags.map((rf) => (
                              <span key={rf} className="pill amber">
                                {rf}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>
                      <div style={{ display: "flex", gap: 6, flexShrink: 0 }}>
                        <button className="btn" onClick={() => void handleToggleMcp(srv, true)}>
                          Dry-Run
                        </button>
                        <button
                          className={`btn ${srv.enabled ? "danger" : "primary"}`}
                          onClick={() => void handleToggleMcp(srv, false)}
                        >
                          {srv.enabled ? "Disable" : "Enable"}
                        </button>
                      </div>
                    </div>
                  ))
                )}
              </div>

              <div className="card">
                <div className="section-header">
                  <span className="section-title">
                    Audit Findings (Grade {status.audit.grade} · {status.audit.score}/100)
                  </span>
                </div>
                {status.audit.findings.length === 0 ? (
                  <p style={{ color: "var(--green)" }}>All checks passed cleanly.</p>
                ) : (
                  status.audit.findings.map((f, i) => (
                    <div className="finding-item" key={`${f.id}-${i}`}>
                      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                        <span className={`pill ${severityPillClass(f.severity)}`}>
                          {f.severity.toUpperCase()}
                        </span>
                        <span className="mono muted">{f.id}</span>
                        <strong>{f.title}</strong>
                      </div>
                      <div className="muted" style={{ fontSize: 12 }}>
                        {f.detail}
                      </div>
                      <div className="fix-code">{f.remediation}</div>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}

          {view === "guard" && (
            <div className="two-col">
              <div className="card">
                <div className="section-header">
                  <span className="section-title">Claude Code PreToolUse Guardrail</span>
                  <span className={`pill ${status?.guard_installed ? "green" : "amber"}`}>
                    {status?.guard_installed ? "ARMED" : "NOT INSTALLED"}
                  </span>
                </div>
                <p className="muted" style={{ marginBottom: 12, lineHeight: 1.5 }}>
                  Registers <code>cage guard hook</code> inside <code>~/.claude/settings.json</code>{" "}
                  (automatic backup created first). Blocks destructive deletes, database drops,
                  cloud volume deletion, and credential exfiltration in milliseconds — with zero
                  kernel extensions.
                </p>
                <div style={{ display: "flex", gap: 8, marginBottom: 18 }}>
                  <button className="btn" onClick={() => void handleInstallGuard(true)}>
                    Preview Install (Dry-Run)
                  </button>
                  <button className="btn primary" onClick={() => void handleInstallGuard(false)}>
                    Install PreToolUse Hook
                  </button>
                </div>

                <div className="section-header">
                  <span className="section-title">Rule Sandbox Tester</span>
                </div>
                <div style={{ display: "flex", gap: 8, marginBottom: 10 }}>
                  <input
                    className="input mono"
                    value={guardInput}
                    onChange={(e) => setGuardInput(e.target.value)}
                    placeholder="Test a shell command (e.g. railway volume delete prod)"
                  />
                  <button className="btn primary" onClick={() => void handleCheckCommand()}>
                    Evaluate
                  </button>
                </div>

                {guardVerdict && (
                  <div className="finding-item">
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <span
                        className={`pill ${
                          guardVerdict.decision === "block"
                            ? "red"
                            : guardVerdict.decision === "warn"
                            ? "amber"
                            : "green"
                        }`}
                      >
                        {guardVerdict.decision.toUpperCase()}
                      </span>
                      {guardVerdict.rule_id && <span className="mono">{guardVerdict.rule_id}</span>}
                    </div>
                    <div>{guardVerdict.reason}</div>
                  </div>
                )}
              </div>

              <div className="card">
                <div className="section-header">
                  <span className="section-title">Cage Pro Lifetime License (Creem)</span>
                  <span className={`pill ${license?.active ? "green" : "muted"}`}>
                    {license?.active ? license.plan.toUpperCase() : "FREE PREVIEW"}
                  </span>
                </div>
                <p className="muted" style={{ marginBottom: 12, lineHeight: 1.5 }}>
                  Open-source CLI is free forever (MIT). Cage Desktop Pro is a{" "}
                  <strong>$9 Early Bird / $19 Lifetime one-time purchase</strong> for up to 2
                  machines — no subscriptions, zero telemetry, 14-day offline grace cache.
                </p>

                {license?.active ? (
                  <div className="finding-item">
                    <div>
                      <strong>Key:</strong> <span className="mono">{license.masked_key}</span>
                    </div>
                    <div className="muted">
                      Machine: <span className="mono">{license.instance_id}</span> · Provider:{" "}
                      {license.provider}
                    </div>
                    <div style={{ marginTop: 8 }}>
                      <button className="btn danger" onClick={() => void handleDeactivateLicense()}>
                        Deactivate on This Device
                      </button>
                    </div>
                  </div>
                ) : (
                  <>
                    <div style={{ display: "flex", gap: 8, marginBottom: 10 }}>
                      <input
                        className="input mono"
                        value={licenseInput}
                        onChange={(e) => setLicenseInput(e.target.value)}
                        placeholder="Enter Creem key or CAGE-EVAL-2026"
                      />
                      <button className="btn primary" onClick={() => void handleActivateLicense()}>
                        Activate
                      </button>
                    </div>
                    <p className="muted" style={{ fontSize: 11.5 }}>
                      Dev tip: enter <code>CAGE-EVAL-2026</code> to test Pro activation locally
                      without a live Creem API key.
                    </p>
                  </>
                )}
              </div>
            </div>
          )}
        </div>
      </main>
    </div>
  );
}

function DailySpendChart({
  rows,
}: {
  rows: { date: string; usage: { cost_usd: number; turns: number } }[];
}) {
  if (rows.length === 0) {
    return <p className="muted">No daily AI spend recorded in this window.</p>;
  }
  const max = Math.max(0.01, ...rows.map((r) => r.usage.cost_usd));
  return (
    <div
      style={{
        display: "flex",
        alignItems: "flex-end",
        gap: 6,
        height: 150,
        paddingTop: 14,
      }}
    >
      {rows.map((r) => {
        const h = Math.max(4, Math.round((r.usage.cost_usd / max) * 110));
        return (
          <div
            key={r.date}
            title={`${r.date}: ${fmtUsd(r.usage.cost_usd)} (${r.usage.turns} turns)`}
            style={{
              flex: 1,
              display: "flex",
              flexDirection: "column",
              alignItems: "center",
              gap: 6,
            }}
          >
            <div
              style={{
                width: "100%",
                maxWidth: 26,
                height: h,
                borderRadius: "5px 5px 2px 2px",
                background: "linear-gradient(180deg, #22d3ee 0%, rgba(34,211,238,0.35) 100%)",
              }}
            />
            <span className="mono muted" style={{ fontSize: 10 }}>
              {r.date.slice(5)}
            </span>
          </div>
        );
      })}
    </div>
  );
}
