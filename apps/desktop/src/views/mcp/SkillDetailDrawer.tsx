import { useEffect, useRef, useState } from "react";
import { FolderOpen, Link2, ShieldAlert, Trash2 } from "lucide-react";
import { InspectorDrawer } from "../../components/ui/InspectorDrawer";
import type { SkillRuleItem } from "../../types";
import { fmtBytes, fmtTokens } from "../../utils";
import { SKILL_SYNC_TARGET_CHIPS } from "./types";

interface Props {
  activeSkill: SkillRuleItem | null;
  skillSyncTargets: string[];
  onToggleSkillSyncTarget: (id: string) => void;
  onSyncSkill?: (skillName: string, targets?: string[]) => Promise<void>;
  onUninstallSkill: (item: SkillRuleItem, dryRun: boolean) => Promise<boolean>;
  onOpenPath: (path: string) => void;
  onClose: () => void;
}

export function SkillDetailDrawer({
  activeSkill,
  skillSyncTargets,
  onToggleSkillSyncTarget,
  onSyncSkill,
  onUninstallSkill,
  onOpenPath,
  onClose,
}: Props) {
  const [confirmDrawerUninstall, setConfirmDrawerUninstall] = useState(false);
  const [uninstalling, setUninstalling] = useState(false);
  const [syncingSkill, setSyncingSkill] = useState(false);

  const activeSkillPath = activeSkill?.path ?? null;
  const activeSkillPathRef = useRef<string | null>(activeSkillPath);
  activeSkillPathRef.current = activeSkillPath;

  useEffect(() => {
    setConfirmDrawerUninstall(false);
  }, [activeSkillPath]);

  if (!activeSkill) return null;

  return (
    <InspectorDrawer
      title={`${activeSkill.kind === "skill" ? "技能" : "规则"}详情 · ${activeSkill.name}`}
      onClose={onClose}
    >
      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
        <span className={`tag ${activeSkill.kind === "skill" ? "indigo" : "accent"}`}>
          {activeSkill.kind === "skill" ? "Agent 技能" : "全局规则"}
        </span>
        <span className="tag muted">{activeSkill.source}</span>
        {activeSkill.is_symlink && (
          <span className="tag accent">
            <Link2 size={10} /> 软链接
          </span>
        )}
      </div>

      <div className="secondary" style={{ fontSize: 12, lineHeight: 1.5 }}>
        {activeSkill.summary}
      </div>

      <div className="kv-block">
        <span className="kv-label">卸载目标路径</span>
        <div className="kv-code">{activeSkill.uninstall_target || activeSkill.path}</div>
      </div>

      {activeSkill.is_symlink ? (
        <div
          className="kv-code"
          style={{
            fontFamily: "var(--font-sans)",
            borderColor: "var(--accent-border)",
            background: "var(--accent-soft)",
            display: "flex",
            flexDirection: "column",
            gap: 4,
          }}
        >
          <div style={{ fontWeight: 600, color: "var(--accent)", fontSize: 12 }}>
            软链接指向
          </div>
          <div className="mono" style={{ fontSize: 11.5 }}>
            {activeSkill.symlink_target ?? "-"}
          </div>
        </div>
      ) : (
        <div
          className="kv-code"
          style={{
            fontFamily: "var(--font-sans)",
            display: "flex",
            alignItems: "center",
            gap: 7,
          }}
        >
          <ShieldAlert size={13} style={{ color: "var(--emerald)", flexShrink: 0 }} />
          <span className="secondary" style={{ fontSize: 11.5 }}>
            卸载移入系统废纸篓
          </span>
        </div>
      )}

      <div className="kv-block">
        <span className="kv-label">文件体积与 Token 估算</span>
        <div className="kv-code">
          {fmtBytes(activeSkill.size_bytes)} · 约 {fmtTokens(activeSkill.estimated_tokens)} Tokens
        </div>
      </div>

      {activeSkill.kind === "skill" && onSyncSkill && (
        <div className="kv-block">
          <span className="kv-label">同步目标</span>
          <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
            {SKILL_SYNC_TARGET_CHIPS.map((t) => {
              const active = skillSyncTargets.includes(t.id);
              return (
                <button
                  key={t.id}
                  type="button"
                  className={`btn sm ${active ? "primary" : "ghost"}`}
                  onClick={() => onToggleSkillSyncTarget(t.id)}
                >
                  {t.label}
                </button>
              );
            })}
          </div>
          <button
            type="button"
            className="btn primary sm"
            style={{ alignSelf: "flex-start", marginTop: 6 }}
            disabled={syncingSkill}
            onClick={async () => {
              if (syncingSkill) return;
              setSyncingSkill(true);
              try {
                await onSyncSkill(activeSkill.name, skillSyncTargets);
              } finally {
                setSyncingSkill(false);
              }
            }}
          >
            {syncingSkill ? "同步中..." : "同步至所选"}
          </button>
        </div>
      )}

      {confirmDrawerUninstall && (
        <div
          className="kv-code"
          style={{
            fontFamily: "var(--font-sans)",
            borderColor: "var(--coral-border)",
            background: "var(--coral-soft)",
            display: "flex",
            flexDirection: "column",
            gap: 8,
          }}
        >
          <div style={{ fontSize: 12, color: "var(--coral)" }}>
            {activeSkill.is_symlink
              ? `确认解除「${activeSkill.name}」的软链接？`
              : `确认卸载「${activeSkill.name}」并移入系统废纸篓？`}
          </div>
          <div style={{ display: "flex", gap: 6 }}>
            <button
              className="btn danger sm"
              disabled={uninstalling}
              onClick={async () => {
                const targetPath = activeSkill.path;
                setUninstalling(true);
                try {
                  const ok = await onUninstallSkill(activeSkill, false);
                  if (ok && activeSkillPathRef.current === targetPath) {
                    setConfirmDrawerUninstall(false);
                    onClose();
                  }
                } finally {
                  setUninstalling(false);
                }
              }}
            >
              确认卸载
            </button>
            <button className="btn ghost sm" onClick={() => setConfirmDrawerUninstall(false)}>
              取消
            </button>
          </div>
        </div>
      )}

      <div style={{ display: "flex", gap: 6, flexWrap: "wrap", paddingTop: 4 }}>
        <button className="btn sm" onClick={() => onOpenPath(activeSkill.path)}>
          <FolderOpen size={12} /> 打开文件
        </button>
        <button className="btn sm" onClick={() => onUninstallSkill(activeSkill, true)}>
          演练预览
        </button>
        <button
          className="btn danger sm"
          onClick={() => setConfirmDrawerUninstall((v) => !v)}
        >
          <Trash2 size={12} /> {activeSkill.is_symlink ? "移除软链" : "卸载"}
        </button>
      </div>
    </InspectorDrawer>
  );
}
