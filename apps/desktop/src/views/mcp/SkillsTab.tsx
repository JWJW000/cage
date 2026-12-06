import { useState } from "react";
import {
  FileCode2,
  FolderOpen,
  Link2,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Trash2,
} from "lucide-react";
import { clickableRowProps } from "../../lib/a11y";
import type { SkillRuleItem, SkillsSecurityReport } from "../../types";
import { fmtBytes, fmtTokens, sevLabel, sevTone } from "../../utils";
import { SKILL_SYNC_TARGET_CHIPS, skillCategoryLabel } from "./types";

interface Props {
  visible: boolean;
  skills: SkillRuleItem[];
  activeSkillPath: string | null;
  skillsSecurity: SkillsSecurityReport | null;
  scanningSkills: boolean;
  skillSyncTargets: string[];
  onToggleSkillSyncTarget: (id: string) => void;
  onScanSkillsSecurity?: () => Promise<void>;
  onSyncSkill?: (skillName: string, targets?: string[]) => Promise<void>;
  onSelectSkill: (path: string) => void;
  onOpenPath: (path: string) => void;
}

export function SkillsTab({
  visible,
  skills,
  activeSkillPath,
  skillsSecurity,
  scanningSkills,
  skillSyncTargets,
  onToggleSkillSyncTarget,
  onScanSkillsSecurity,
  onSyncSkill,
  onSelectSkill,
  onOpenPath,
}: Props) {
  const [skillsExpanded, setSkillsExpanded] = useState(false);
  const [syncingSkillName, setSyncingSkillName] = useState<string | null>(null);

  if (!visible) return null;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      {onScanSkillsSecurity && (
        <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <ShieldAlert size={14} style={{ color: "var(--amber)" }} />
              <strong style={{ fontSize: 13 }}>Skills 供应链投毒体检</strong>
              {skillsSecurity && (
                <>
                  <span className="tag muted">
                    已扫 {skillsSecurity.scanned_skills} 技能 · {skillsSecurity.scanned_rules} 规则
                  </span>
                  {skillsSecurity.critical_count + skillsSecurity.high_count > 0 ? (
                    <span className="tag coral">
                      高危 · {skillsSecurity.critical_count + skillsSecurity.high_count}
                    </span>
                  ) : (
                    <span className="tag emerald">全部安全</span>
                  )}
                </>
              )}
            </div>
            <button
              className="btn primary sm"
              disabled={scanningSkills}
              onClick={onScanSkillsSecurity}
            >
              <RefreshCw size={12} className={scanningSkills ? "spin" : ""} />
              <span>{scanningSkills ? "扫描中..." : "扫描投毒与脚本"}</span>
            </button>
          </div>
          {skillsSecurity && skillsSecurity.findings.length > 0 && (
            <div className="inset-group" style={{ boxShadow: "none" }}>
              {(skillsExpanded
                ? skillsSecurity.findings
                : skillsSecurity.findings.slice(0, 8)
              ).map((f, idx) => (
                <div key={`${f.skill_name}-${f.rule_id}-${idx}`} className="list-row" style={{ gap: 10 }}>
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                      <span className={`tag ${sevTone(f.severity)}`}>{sevLabel(f.severity)}</span>
                      <strong style={{ fontSize: 12.5 }}>{f.skill_name}</strong>
                      <span className="tag muted">{f.source}</span>
                      <span className="muted mono" style={{ fontSize: 11 }}>{skillCategoryLabel(f.category)}</span>
                    </div>
                    <div className="secondary" style={{ fontSize: 11.5, marginTop: 3 }}>
                      {f.detail}
                    </div>
                  </div>
                  <button
                    className="btn ghost sm"
                    onClick={() => onOpenPath(f.path)}
                  >
                    定位
                  </button>
                </div>
              ))}
              {skillsSecurity.findings.length > 8 && (
                <div className="list-row" style={{ justifyContent: "center" }}>
                  <button
                    type="button"
                    className="btn ghost sm"
                    onClick={() => setSkillsExpanded((v) => !v)}
                  >
                    {skillsExpanded
                      ? "收起列表"
                      : `展开全部 · ${skillsSecurity.findings.length}`}
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      )}
      <div>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap", marginBottom: 8 }}>
          <div className="group-caption" style={{ paddingBottom: 0 }}>
            规则与技能 · {skills.length}
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 5, flexWrap: "wrap" }}>
            <span className="muted" style={{ fontSize: 11.5 }}>同步目标</span>
            {SKILL_SYNC_TARGET_CHIPS.map((t) => {
              const active = skillSyncTargets.includes(t.id);
              return (
                <button
                  key={t.id}
                  type="button"
                  className={`btn sm ${active ? "primary" : "ghost"}`}
                  style={{ height: 22, padding: "0 7px", fontSize: 10.5 }}
                  onClick={() => onToggleSkillSyncTarget(t.id)}
                >
                  {t.label}
                </button>
              );
            })}
          </div>
        </div>
        {skills.length === 0 ? (
          <div className="card muted" style={{ textAlign: "center", padding: 28 }}>
            暂未发现本地 CLAUDE.md、AGENTS.md 或 Skills 技能文件
          </div>
        ) : (
          <div className="skills-grid">
            {skills.map((item) => {
              const isSel = activeSkillPath === item.path;
              return (
                <div
                  key={item.path}
                  className={`skill-card ${isSel ? "selected" : ""}`}
                  onClick={() => onSelectSkill(item.path)}
                  {...clickableRowProps(() => onSelectSkill(item.path))}
                >
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                    <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontWeight: 600, minWidth: 0, flex: 1 }}>
                      {item.kind === "skill" ? (
                        <Sparkles size={13} style={{ color: "var(--indigo)", flexShrink: 0 }} />
                      ) : (
                        <FileCode2 size={13} style={{ color: "var(--accent)", flexShrink: 0 }} />
                      )}
                      <span className="truncate">{item.name}</span>
                    </span>
                    <span style={{ display: "inline-flex", gap: 4, flexShrink: 0 }}>
                      {item.kind === "skill" && onSyncSkill && (
                        <button
                          type="button"
                          className="btn ghost sm"
                          style={{ padding: "1px 6px", fontSize: 10.5 }}
                          title="软链同步至所选 Agent"
                          disabled={syncingSkillName !== null}
                          onClick={async (e) => {
                            e.stopPropagation();
                            if (syncingSkillName !== null) return;
                            setSyncingSkillName(item.name);
                            try {
                              await onSyncSkill(item.name, skillSyncTargets);
                            } finally {
                              setSyncingSkillName(null);
                            }
                          }}
                        >
                          {syncingSkillName === item.name ? "同步中" : "同步"}
                        </button>
                      )}
                      {item.is_symlink && (
                        <span className="tag muted" title={`软链指向 ${item.symlink_target ?? ""}`}>
                          <Link2 size={10} /> 软链
                        </span>
                      )}
                      <span className={`tag ${item.kind === "skill" ? "indigo" : "accent"}`}>
                        {item.kind === "skill" ? "技能" : "规则"}
                      </span>
                    </span>
                  </div>
                  <div className="secondary" style={{ fontSize: 12, lineHeight: 1.45 }}>
                    {item.summary}
                  </div>
                  <div
                    className="muted mono"
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 6,
                      fontSize: 11,
                      marginTop: "auto",
                      paddingTop: 6,
                      borderTop: "1px solid var(--hairline)",
                    }}
                  >
                    <span className="truncate">
                      {item.source} · {fmtBytes(item.size_bytes)} · ~{fmtTokens(item.estimated_tokens)} tok
                    </span>
                    <span
                      style={{ display: "inline-flex", gap: 2, flexShrink: 0 }}
                      onClick={(e) => e.stopPropagation()}
                    >
                      <button
                        type="button"
                        className="icon-btn"
                        style={{ width: 22, height: 22 }}
                        title="打开原文件"
                        onClick={() => onOpenPath(item.path)}
                      >
                        <FolderOpen size={11} />
                      </button>
                      <button
                        type="button"
                        className="icon-btn"
                        style={{ width: 22, height: 22, color: "var(--coral)" }}
                        title={`卸载 ${item.name}`}
                        onClick={() => onSelectSkill(item.path)}
                      >
                        <Trash2 size={11} />
                      </button>
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
