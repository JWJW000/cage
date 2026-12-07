import { useEffect, useMemo, useRef, useState } from "react";
import { Check, FolderOpen, HardDrive } from "lucide-react";
import { SegmentedBar } from "../../components/charts/SegmentedBar";
import { checkboxRowProps } from "../../lib/a11y";
import type { StatusSnapshot } from "../../types";
import { cacheCategoryLabel, fmtBytes } from "../../utils";

interface GuardCleanerTabProps {
  status: StatusSnapshot;
  onCleanCaches: (ids: string[], dryRun: boolean) => void;
  onRescanCaches: () => void;
  onOpenPath: (path: string) => void;
}

export function GuardCleanerTab({
  status,
  onCleanCaches,
  onRescanCaches,
  onOpenPath,
}: GuardCleanerTabProps) {
  const [selectedCacheIds, setSelectedCacheIds] = useState<string[]>(() =>
    status.cleaner.items.filter((i) => i.safe_default).map((i) => i.id)
  );
  const seenItemIdsRef = useRef<Set<string>>(
    new Set(status.cleaner.items.map((i) => i.id))
  );
  const [hoverCat, setHoverCat] = useState<string | null>(null);
  const [catFilter, setCatFilter] = useState<string | null>(null);
  const [confirmClean, setConfirmClean] = useState(false);

  useEffect(() => {
    const validIds = new Set(status.cleaner.items.map((i) => i.id));
    const newlyDiscoveredSafe = status.cleaner.items
      .filter((i) => i.safe_default && !seenItemIdsRef.current.has(i.id))
      .map((i) => i.id);
    seenItemIdsRef.current = validIds;

    setSelectedCacheIds((prev) => {
      const pruned = prev.filter((id) => validIds.has(id));
      if (newlyDiscoveredSafe.length === 0) return pruned;
      const merged = new Set([...pruned, ...newlyDiscoveredSafe]);
      return Array.from(merged);
    });
  }, [status.cleaner.items]);

  useEffect(() => {
    setConfirmClean(false);
  }, [selectedCacheIds]);

  const effectiveCatFilter = useMemo(() => {
    if (!catFilter) return null;
    return status.cleaner.items.some((i) => i.category === catFilter) ? catFilter : null;
  }, [catFilter, status.cleaner.items]);

  const visibleCacheItems = useMemo(() => {
    if (!effectiveCatFilter) return status.cleaner.items;
    return status.cleaner.items.filter((i) => i.category === effectiveCatFilter);
  }, [status.cleaner.items, effectiveCatFilter]);

  const selectedBytes = useMemo(() => {
    const set = new Set(selectedCacheIds);
    return status.cleaner.items
      .filter((i) => set.has(i.id))
      .reduce((acc, i) => acc + i.size_bytes, 0);
  }, [selectedCacheIds, status.cleaner.items]);

  const toggleCacheId = (id: string) => {
    setSelectedCacheIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const selectSafeDefaults = () => {
    setSelectedCacheIds(status.cleaner.items.filter((i) => i.safe_default).map((i) => i.id));
  };

  const selectAllVisible = () => {
    const visibleIds = visibleCacheItems.map((i) => i.id);
    setSelectedCacheIds((prev) => Array.from(new Set([...prev, ...visibleIds])));
  };

  const clearSelection = () => {
    setSelectedCacheIds([]);
  };

  const handleToggleCatFilter = (category: string) => {
    setCatFilter((prev) => (prev === category ? null : category));
  };

  return (
    <>
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
          <div>
            <div className="muted" style={{ fontSize: 12, display: "flex", alignItems: "center", gap: 6 }}>
              <HardDrive size={13} /> 可安全回收的 AI 与开发缓存空间
            </div>
            <div
              className="mono"
              style={{
                fontFamily: "var(--font-display)",
                fontSize: 30,
                fontWeight: 700,
                letterSpacing: "-0.025em",
                marginTop: 2,
              }}
            >
              {fmtBytes(status.cleaner.total_reclaimable_bytes)}
            </div>
          </div>

          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
            <button className="btn" onClick={onRescanCaches}>
              重新扫描
            </button>
          </div>
        </div>

        <SegmentedBar
          height={18}
          highlightId={effectiveCatFilter ?? hoverCat}
          onHover={setHoverCat}
          onSelect={handleToggleCatFilter}
          segments={status.cleaner.categories.map((c) => {
            const info = cacheCategoryLabel(c.category);
            return {
              id: c.category,
              label: `${info.label} · ${fmtBytes(c.bytes)}`,
              value: c.bytes,
              color: info.color,
            };
          })}
        />

        <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center", fontSize: 11.5 }}>
          {status.cleaner.categories.map((c) => {
            const info = cacheCategoryLabel(c.category);
            const active = effectiveCatFilter === c.category;
            const dimmed =
              (effectiveCatFilter && !active) ||
              (!effectiveCatFilter && hoverCat && hoverCat !== c.category);
            return (
              <button
                key={c.category}
                type="button"
                className={`btn ghost sm ${active ? "active" : ""}`}
                style={{
                  height: 24,
                  padding: "0 8px",
                  border: active ? "1px solid var(--accent-border)" : "1px solid transparent",
                  background: active ? "var(--accent-soft)" : undefined,
                  color: active ? "var(--ink-primary)" : "var(--ink-secondary)",
                  opacity: dimmed ? 0.45 : 1,
                }}
                onMouseEnter={() => setHoverCat(c.category)}
                onMouseLeave={() => setHoverCat(null)}
                onClick={() => handleToggleCatFilter(c.category)}
              >
                <span className="dot" style={{ background: info.color }} />
                <span>{info.label}</span>
                <span className="mono">{fmtBytes(c.bytes)}</span>
              </button>
            );
          })}
          {effectiveCatFilter && (
            <button
              type="button"
              className="btn ghost sm"
              onClick={() => setCatFilter(null)}
            >
              显示全部分类
            </button>
          )}
        </div>
      </div>

      {status.cleaner.items.length > 0 && (
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
          <span className="group-caption" style={{ paddingBottom: 0 }}>
            扫描到 {status.cleaner.items.length} 项缓存
            {effectiveCatFilter ? ` · 当前分类 ${visibleCacheItems.length} 项` : ""} · 已选{" "}
            <strong className="mono" style={{ color: "var(--ink-primary)" }}>
              {selectedCacheIds.length}
            </strong>{" "}
            项 · {fmtBytes(selectedBytes)}
          </span>
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            <button className="btn ghost sm" onClick={selectSafeDefaults}>
              仅选安全项
            </button>
            <button className="btn ghost sm" onClick={selectAllVisible}>
              全选{effectiveCatFilter ? "当前分类" : ""}
            </button>
            <button
              className="btn ghost sm"
              disabled={selectedCacheIds.length === 0}
              onClick={clearSelection}
            >
              清空勾选
            </button>
          </div>
        </div>
      )}

      <div className="inset-group">
        {visibleCacheItems.length === 0 ? (
          <div className="list-row muted" style={{ justifyContent: "center", padding: 26 }}>
            {effectiveCatFilter ? "当前分类下暂无可清理项" : "暂无可清理缓存"}
          </div>
        ) : (
          visibleCacheItems.map((item) => {
            const checked = selectedCacheIds.includes(item.id);
            const info = cacheCategoryLabel(item.category);
            const highlighted = !effectiveCatFilter && hoverCat === item.category;
            return (
              <div
                key={item.id}
                className={`list-row clickable ${highlighted ? "selected" : ""}`}
                onClick={() => toggleCacheId(item.id)}
                {...checkboxRowProps(checked, () => toggleCacheId(item.id), `选择清理 ${item.name}`)}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 11, minWidth: 0, flex: 1 }}>
                  <span className={`mac-check ${checked ? "checked" : ""}`}>
                    {checked && <Check size={11} strokeWidth={3} />}
                  </span>
                  <span className="dot" style={{ background: info.color }} />
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
                      <strong>{item.name}</strong>
                      {item.app_running_blocker && (
                        <span className="tag amber">
                          需先退出 {item.app_running_blocker}
                        </span>
                      )}
                      {item.warning && !item.app_running_blocker && (
                        <span className="tag muted">{item.warning}</span>
                      )}
                    </div>
                    <div className="muted mono truncate" style={{ fontSize: 11, marginTop: 2 }}>
                      {item.path_display} · {item.file_count} 个文件
                    </div>
                  </div>
                </div>
                <div
                  style={{ display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}
                >
                  <span
                    className="row-actions-hover"
                    onClick={(e) => e.stopPropagation()}
                  >
                    {(() => {
                      const primaryOpenPath = item.path_display.split(" · ")[0].trim();
                      return (
                        <button
                          type="button"
                          className="icon-btn"
                          title={`在访达中打开 ${primaryOpenPath}`}
                          onClick={() => onOpenPath(primaryOpenPath)}
                        >
                          <FolderOpen size={13} />
                        </button>
                      );
                    })()}
                  </span>
                  <span className="mono" style={{ fontWeight: 600, minWidth: 68, textAlign: "right" }}>
                    {fmtBytes(item.size_bytes)}
                  </span>
                </div>
              </div>
            );
          })
        )}
      </div>

      {status.cleaner.items.length > 0 && (
        <div className="cleaner-sticky-bar">
          <div style={{ fontSize: 12 }} className="secondary">
            已勾选 <strong className="mono" style={{ color: "var(--ink-primary)" }}>{selectedCacheIds.length}</strong> / {status.cleaner.items.length} 项 · 预计释放{" "}
            <strong className="mono" style={{ color: "var(--accent)" }}>{fmtBytes(selectedBytes)}</strong>
          </div>
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <button
              className="btn sm"
              disabled={selectedCacheIds.length === 0}
              onClick={() => onCleanCaches(selectedCacheIds, true)}
            >
              演练预览
            </button>
            {confirmClean ? (
              <>
                <button
                  className="btn danger sm"
                  onClick={() => {
                    onCleanCaches(selectedCacheIds, false);
                    setConfirmClean(false);
                  }}
                >
                  确认清理 {selectedCacheIds.length} 项 · {fmtBytes(selectedBytes)}
                </button>
                <button className="btn ghost sm" onClick={() => setConfirmClean(false)}>
                  取消
                </button>
              </>
            ) : (
              <button
                className="btn primary sm"
                disabled={selectedCacheIds.length === 0}
                onClick={() => setConfirmClean(true)}
              >
                清理 {fmtBytes(selectedBytes)}
              </button>
            )}
          </div>
        </div>
      )}
    </>
  );
}
