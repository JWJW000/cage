import { useState } from "react";
import { ShieldCheck, Wrench } from "lucide-react";
import type { DoctorReport } from "../../types";

type NavTarget = {
  view: "memory" | "runtime" | "billing" | "mcp" | "guard" | "settings";
  subTab?: string;
  label: string;
};

function doctorCheckNavTarget(checkId: string): NavTarget | null {
  switch (checkId) {
    case "DOC-CLI":
    case "DOC-CONFIG":
    case "DOC-APPROVAL":
      return { view: "settings", subTab: "general", label: "前往设置" };
    case "DOC-HOOKS":
    case "DOC-SANDBOX":
      return { view: "guard", subTab: "guard", label: "前往护栏" };
    case "DOC-TRACE":
      return { view: "guard", subTab: "trace", label: "查看追踪" };
    case "DOC-GATEWAY-DUP":
    case "DOC-GATEWAY":
      return { view: "mcp", subTab: "gateway", label: "按需网关" };
    case "DOC-MCP-PINS":
      return { view: "mcp", subTab: "mcp", label: "MCP 体检" };
    case "DOC-POLICY":
      return { view: "memory", subTab: "sources", label: "仓级策略" };
    default:
      return null;
  }
}

interface Props {
  doctorReport: DoctorReport | null;
  runningDoctor: boolean;
  onRunDoctor?: (fix: boolean) => Promise<void> | void;
  onNavigate: (view: "memory" | "runtime" | "billing" | "mcp" | "guard" | "settings", subTab?: string) => void;
}

export function OverviewDoctorCard({
  doctorReport,
  runningDoctor,
  onRunDoctor,
  onNavigate,
}: Props) {
  const [doctorExpanded, setDoctorExpanded] = useState(false);

  return (
    <section className="card" style={{ display: "flex", flexDirection: "column", gap: 8, padding: "11px 14px" }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <ShieldCheck size={14} style={{ color: "var(--emerald)" }} />
          <span style={{ fontWeight: 600, fontSize: 13 }}>环境体检</span>
          {doctorReport && (
            <>
              <span
                className={`tag ${
                  doctorReport.fail_count > 0
                    ? "coral"
                    : doctorReport.warn_count > 0
                    ? "amber"
                    : "emerald"
                }`}
              >
                {doctorReport.score} 分 · {doctorReport.healthy_count}/{doctorReport.checks.length} 正常
              </span>
              {doctorReport.warn_count > 0 && (
                <span className="muted mono" style={{ fontSize: 11 }}>
                  {doctorReport.warn_count} 项提示
                </span>
              )}
            </>
          )}
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          <button
            type="button"
            className="btn ghost sm"
            onClick={() => onNavigate("runtime", "checkpoints")}
          >
            影子快照
          </button>
          <button
            type="button"
            className="btn ghost sm"
            onClick={() => onNavigate("guard", "trace")}
          >
            工具追踪
          </button>
          {doctorReport && doctorReport.checks.some((c) => c.fixable) && onRunDoctor && (
            <button
              type="button"
              className="btn primary sm"
              disabled={runningDoctor}
              onClick={() => onRunDoctor(true)}
            >
              <Wrench size={11} /> {runningDoctor ? "修复中" : "一键修复"}
            </button>
          )}
          {onRunDoctor && (
            <button
              type="button"
              className="btn sm"
              disabled={runningDoctor}
              onClick={() => onRunDoctor(false)}
            >
              {runningDoctor ? "体检中" : "重新体检"}
            </button>
          )}
          {doctorReport && doctorReport.checks.length > 0 && (
            <button
              type="button"
              className="btn ghost sm"
              onClick={() => setDoctorExpanded((v) => !v)}
            >
              {doctorExpanded ? "收起" : "明细"}
            </button>
          )}
        </div>
      </div>
      {doctorReport && (doctorExpanded || doctorReport.warn_count > 0 || doctorReport.fail_count > 0) && (
        <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
          {(doctorExpanded
            ? doctorReport.checks
            : doctorReport.checks.filter((c) => c.status !== "ok").slice(0, 3)
          ).map((chk) => {
            const target = doctorCheckNavTarget(chk.id);
            return (
              <div
                key={chk.id}
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                  padding: "5px 8px",
                  borderRadius: 7,
                  background: "var(--bg-well)",
                  fontSize: 11.5,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 7, minWidth: 0, flex: 1 }}>
                  <span
                    className={`dot ${
                      chk.status === "ok"
                        ? "emerald"
                        : chk.status === "warn"
                        ? "amber"
                        : "coral"
                    }`}
                  />
                  <strong style={{ flexShrink: 0 }}>{chk.title}</strong>
                  <span className="muted truncate" title={chk.detail}>{chk.detail}</span>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 5, flexShrink: 0 }}>
                  {chk.fix_applied && <span className="tag emerald">已修复</span>}
                  {target && (
                    <button
                      type="button"
                      className="btn ghost sm"
                      style={{ height: 22, padding: "0 7px", fontSize: 11 }}
                      onClick={() => onNavigate(target.view, target.subTab)}
                    >
                      {target.label}
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
