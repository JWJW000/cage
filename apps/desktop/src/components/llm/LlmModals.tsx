import { useRef, type Dispatch, type SetStateAction } from "react";
import { Download, RefreshCw, X } from "lucide-react";
import { useDialogFocusTrap } from "../../lib/a11y";
import { SegmentedControl } from "../ui/SegmentedControl";
import type { LlmPresetDef, LocalImportSource } from "../../types";
import { PRESET_GROUPS, PROTOCOL_SHORT } from "./llmMeta";

interface PresetPickerModalProps {
  presets: LlmPresetDef[];
  onClose: () => void;
  onSelectPreset: (preset: LlmPresetDef) => void;
}

export function LlmPresetPickerModal({
  presets,
  onClose,
  onSelectPreset,
}: PresetPickerModalProps) {
  const sheetRef = useRef<HTMLDivElement>(null);
  useDialogFocusTrap(true, sheetRef);

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        ref={sheetRef}
        className="modal-sheet"
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-label="添加服务商"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <div style={{ fontWeight: 600, fontSize: 14 }}>添加服务商</div>
          <button type="button" className="icon-btn" aria-label="关闭弹窗" onClick={onClose}>
            <X size={14} />
          </button>
        </div>
        <div className="modal-body">
          {PRESET_GROUPS.map((grp) => {
            const items = presets.filter((p) => p.group === grp.id);
            if (items.length === 0) return null;
            return (
              <div key={grp.id} style={{ display: "flex", flexDirection: "column", gap: 7 }}>
                <div className="group-caption" style={{ marginBottom: 0 }}>
                  {grp.title}
                </div>
                <div className="preset-grid">
                  {items.map((pr) => (
                    <button
                      key={pr.id}
                      className="preset-tile"
                      onClick={() => onSelectPreset(pr)}
                    >
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                        <strong style={{ fontSize: 12.5 }}>{pr.name}</strong>
                        <span className="tag muted" style={{ fontSize: 10 }}>
                          {PROTOCOL_SHORT[pr.protocol] ?? pr.protocol}
                        </span>
                      </div>
                      <div className="muted mono truncate" style={{ fontSize: 10.5 }}>
                        {pr.base_url.replace(/^https?:\/\//, "")}
                      </div>
                    </button>
                  ))}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

interface LocalImportModalProps {
  scanningLocal: boolean;
  importingLocal: boolean;
  localSources: LocalImportSource[];
  selectedPicks: Record<string, "add" | "replace">;
  setSelectedPicks: Dispatch<SetStateAction<Record<string, "add" | "replace">>>;
  showSkippedBySource: Record<string, boolean>;
  setShowSkippedBySource: Dispatch<SetStateAction<Record<string, boolean>>>;
  onRescan: () => void;
  onConfirmImport: () => void;
  onClose: () => void;
}

export function LlmLocalImportModal({
  scanningLocal,
  importingLocal,
  localSources,
  selectedPicks,
  setSelectedPicks,
  showSkippedBySource,
  setShowSkippedBySource,
  onRescan,
  onConfirmImport,
  onClose,
}: LocalImportModalProps) {
  const sheetRef = useRef<HTMLDivElement>(null);
  useDialogFocusTrap(true, sheetRef);
  const selectedPickCount = Object.keys(selectedPicks).length;
  const foundSourceCount = localSources.filter((s) => s.found).length;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        ref={sheetRef}
        className="modal-sheet"
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-label="从本机导入"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <div style={{ fontWeight: 600, fontSize: 14 }}>从本机导入</div>
          <button type="button" className="icon-btn" aria-label="关闭弹窗" onClick={onClose}>
            <X size={14} />
          </button>
        </div>

        <div className="modal-body">
          {scanningLocal ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 10, padding: "12px 0" }}>
              <div className="skeleton" style={{ height: 68 }} />
              <div className="skeleton" style={{ height: 68 }} />
            </div>
          ) : foundSourceCount === 0 ? (
            <div className="muted" style={{ textAlign: "center", padding: "28px 12px" }}>
              未发现可导入的本机配置
            </div>
          ) : (
            localSources
              .filter((s) => s.found)
              .map((src) => {
                const activeItems = src.items.filter((it) => !it.skip_reason);
                const skippedItems = src.items.filter((it) => Boolean(it.skip_reason));
                const expandSkipped = Boolean(showSkippedBySource[src.id]);
                const visibleItems = expandSkipped ? src.items : activeItems;
                return (
                  <div key={src.id} style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 8,
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 7 }}>
                        <span style={{ fontWeight: 600, fontSize: 12.5 }}>{src.name}</span>
                        {skippedItems.length > 0 && (
                          <button
                            className="btn ghost sm"
                            style={{ fontSize: 10.5, padding: "2px 6px" }}
                            onClick={() =>
                              setShowSkippedBySource((prev) => ({
                                ...prev,
                                [src.id]: !prev[src.id],
                              }))
                            }
                          >
                            {expandSkipped
                              ? `隐藏已跳过 · ${skippedItems.length}`
                              : `已跳过 · ${skippedItems.length}`}
                          </button>
                        )}
                      </div>
                      <span className="muted mono truncate" style={{ fontSize: 10.5, maxWidth: "52%" }}>
                        {src.path}
                      </span>
                    </div>

                    {src.error && (
                      <div className="tag coral" style={{ alignSelf: "flex-start" }}>
                        {src.error}
                      </div>
                    )}

                    <div className="inset-group">
                      {visibleItems.length === 0 ? (
                        <div className="list-row muted" style={{ fontSize: 12 }}>
                          无可导入项
                        </div>
                      ) : (
                        visibleItems.map((it) => {
                          const pickKey = `${src.id}::${it.ref_id}`;
                          const checked = Boolean(selectedPicks[pickKey]);
                          const mode = selectedPicks[pickKey] ?? "add";
                          const disabled = Boolean(it.skip_reason) || it.status === "same";

                          return (
                            <div
                              key={pickKey}
                              className="list-row"
                              style={{
                                opacity: disabled ? 0.56 : 1,
                                alignItems: "flex-start",
                                padding: "9px 12px",
                                gap: 10,
                              }}
                            >
                              <input
                                type="checkbox"
                                aria-label={`选择导入 ${it.name}`}
                                disabled={disabled}
                                checked={checked}
                                style={{
                                  marginTop: 3,
                                  accentColor: "var(--accent)",
                                  cursor: disabled ? "not-allowed" : "pointer",
                                }}
                                onChange={(e) => {
                                  setSelectedPicks((prev) => {
                                    const next = { ...prev };
                                    if (e.target.checked) next[pickKey] = "add";
                                    else delete next[pickKey];
                                    return next;
                                  });
                                }}
                              />

                              <div style={{ flex: 1, minWidth: 0 }}>
                                <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                                  <strong style={{ fontSize: 12.5 }}>{it.name}</strong>
                                  <span className="tag muted mono" style={{ fontSize: 10 }}>
                                    {PROTOCOL_SHORT[it.protocol] ?? it.protocol}
                                  </span>
                                  {it.skip_reason ? (
                                    <span className="tag muted" style={{ fontSize: 10 }}>
                                      {it.skip_reason}
                                    </span>
                                  ) : it.status === "same" ? (
                                    <span className="tag emerald" style={{ fontSize: 10 }}>
                                      已存在
                                    </span>
                                  ) : it.status === "conflict" ? (
                                    <span className="tag amber" style={{ fontSize: 10 }}>
                                      同名冲突
                                    </span>
                                  ) : (
                                    <span className="tag accent" style={{ fontSize: 10 }}>
                                      可导入
                                    </span>
                                  )}
                                </div>
                                {it.base_url && (
                                  <div className="muted mono truncate" style={{ fontSize: 11, marginTop: 2 }}>
                                    {it.base_url} · {it.key_hint}
                                    {it.models.length > 0 ? ` · ${it.models.length} 模型` : ""}
                                  </div>
                                )}
                              </div>

                              {checked && it.status === "conflict" && (
                                <SegmentedControl
                                  value={mode}
                                  onChange={(m) =>
                                    setSelectedPicks((prev) => ({
                                      ...prev,
                                      [pickKey]: m as "add" | "replace",
                                    }))
                                  }
                                  options={[
                                    { value: "add", label: "追加" },
                                    { value: "replace", label: "覆盖" },
                                  ]}
                                />
                              )}
                            </div>
                          );
                        })
                      )}
                    </div>
                  </div>
                );
              })
          )}
        </div>

        <div className="modal-footer">
          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <button className="btn ghost sm" disabled={scanningLocal || importingLocal} onClick={onRescan}>
              <RefreshCw size={12} className={scanningLocal ? "spin" : ""} /> 重新扫描
            </button>
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            <button className="btn sm" onClick={onClose}>
              取消
            </button>
            <button
              className="btn primary sm"
              disabled={selectedPickCount === 0 || importingLocal || scanningLocal}
              onClick={onConfirmImport}
            >
              <Download size={12} className={importingLocal ? "spin" : ""} />
              <span>{importingLocal ? "导入中..." : `导入 ${selectedPickCount} 项`}</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
