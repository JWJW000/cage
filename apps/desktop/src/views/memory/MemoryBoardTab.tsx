import { ChevronRight, Pencil, Pin, Sparkles } from "lucide-react";
import { clickableRowProps } from "../../lib/a11y";
import type { MemoryFact, ProjectMemoryDetail } from "../../types";
import { CAT_META, STATUS_META, looksEnglish, type CatFilter, type StatusFilter } from "./shared";

interface Props {
  detail: ProjectMemoryDetail;
  filteredFacts: MemoryFact[];
  driftTotal: number;
  statusFilter: StatusFilter;
  catFilter: CatFilter;
  dismissedFactsCount: number;
  activeFactId: string | null;
  onChangeStatusFilter: (next: StatusFilter) => void;
  onChangeCatFilter: (next: CatFilter) => void;
  onSelectFact: (fact: MemoryFact) => void;
  onPinFact: (factId: string, pinned: boolean) => void;
  onTriggerFactAction: (fact: MemoryFact, kind: "analyze" | "edit") => void;
}

export function MemoryBoardTab({
  detail,
  filteredFacts,
  driftTotal,
  statusFilter,
  catFilter,
  dismissedFactsCount,
  activeFactId,
  onChangeStatusFilter: setStatusFilter,
  onChangeCatFilter: setCatFilter,
  onSelectFact: setSelectedFact,
  onPinFact,
  onTriggerFactAction,
}: Props) {
  return (
    <>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
        <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
          {(
            [
              ["all", "全部"],
              ["drift", `幻觉与冲突 · ${driftTotal}`],
              ["stale", `疑似过期 · ${detail.summary.stale_count}`],
              ["pinned", `人工锁定 · ${detail.summary.pinned_count}`],
              ["llm", "AI 提炼"],
              ...(dismissedFactsCount > 0
                ? ([["dismissed", `已忽略 · ${dismissedFactsCount}`]] as [StatusFilter, string][])
                : []),
            ] as [StatusFilter, string][]
          ).map(([val, label]) => (
            <button
              key={val}
              className={`btn sm ${statusFilter === val ? "primary" : "ghost"}`}
              onClick={() => setStatusFilter(val)}
            >
              {label}
            </button>
          ))}
        </div>
        <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
          {(
            [
              ["all", "全分类"],
              ["constraint", "红线"],
              ["architecture", "架构"],
              ["decision", "决策"],
              ["gotcha", "踩坑"],
              ["command", "命令"],
            ] as [CatFilter, string][]
          ).map(([val, label]) => (
            <button
              key={val}
              className={`btn sm ${catFilter === val ? "" : "ghost"}`}
              style={catFilter === val ? { borderColor: "var(--accent-border)", color: "var(--accent)" } : undefined}
              onClick={() => setCatFilter(val)}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      <div className="inset-group">
        {filteredFacts.length === 0 ? (
          <div className="list-row muted" style={{ justifyContent: "center", padding: 28 }}>
            当前筛选条件下没有关键记忆条目
          </div>
        ) : (
          filteredFacts.map((f) => {
            const cat = CAT_META[f.category] ?? { label: f.category, tone: "muted" };
            const st = STATUS_META[f.status] ?? { label: f.status, tone: "muted" };
            const isSel = activeFactId === f.id;
            return (
              <div
                key={f.id}
                className={`list-row clickable ${isSel ? "selected" : ""}`}
                style={{ alignItems: "flex-start", padding: "10px 14px" }}
                onClick={() => setSelectedFact(f)}
                {...clickableRowProps(() => setSelectedFact(f))}
              >
                <div style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column", gap: 4 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                    {f.pinned && (
                      <Pin size={12} style={{ color: "var(--accent)", flexShrink: 0 }} />
                    )}
                    <span className={`tag ${st.tone}`}>{st.label}</span>
                    <span className={`tag ${cat.tone}`}>{cat.label}</span>
                    {f.suggested_fix && (
                      <span className="tag emerald">可修复</span>
                    )}
                    {looksEnglish(`${f.title} ${f.detail}`) && (
                      <span className="tag indigo">EN</span>
                    )}
                    {f.origin === "llm" && <span className="tag indigo">AI 提炼</span>}
                    <strong className="truncate" style={{ fontSize: 13 }}>
                      {f.title}
                    </strong>
                  </div>
                  <div className="secondary" style={{ fontSize: 12 }}>
                    {f.evidence}
                  </div>
                  <div className="muted mono truncate" style={{ fontSize: 11 }}>
                    {f.source_label}
                    {f.line_number ? ` · 第 ${f.line_number} 行` : ""}
                  </div>
                </div>

                <div
                  style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0, marginTop: 2 }}
                  onClick={(e) => e.stopPropagation()}
                >
                  <span className="row-actions-hover">
                    <button
                      className="icon-btn"
                      title="AI 解析"
                      onClick={() => {
                        onTriggerFactAction(f, "analyze");
                      }}
                    >
                      <Sparkles size={13} style={{ color: "var(--indigo)" }} />
                    </button>
                    <button
                      className="icon-btn"
                      title={f.pinned ? "取消锁定" : "锁定为真相"}
                      onClick={() => onPinFact(f.id, !f.pinned)}
                    >
                      <Pin size={13} style={{ color: f.pinned ? "var(--accent)" : undefined }} />
                    </button>
                    {f.editable && f.line_number && (
                      <button
                        className="icon-btn"
                        title="编辑该行"
                        onClick={() => {
                          onTriggerFactAction(f, "edit");
                        }}
                      >
                        <Pencil size={13} />
                      </button>
                    )}
                  </span>
                  <ChevronRight size={14} className="row-chevron" />
                </div>
              </div>
            );
          })
        )}
      </div>
    </>
  );
}
