import { useEffect, useMemo, useState } from "react";
import { GitBranch, Plus, RefreshCw, Search, Settings } from "lucide-react";
import { ESCAPE_PRIORITY, useEscapeLayer } from "./ui/escapeStack";
import type { WorktreeRepoGroup } from "../types";

interface PaletteItem {
  id: string;
  title: string;
  meta: string;
  icon: "wt" | "new" | "refresh" | "settings";
  run: () => void;
}

interface Props {
  open: boolean;
  repos: WorktreeRepoGroup[];
  onClose: () => void;
  onSelectWorktree: (path: string) => void;
  onOpenDispatch: () => void;
  onRefresh: () => void;
  onOpenSettings: () => void;
}

export function CommandPalette({
  open,
  repos,
  onClose,
  onSelectWorktree,
  onOpenDispatch,
  onRefresh,
  onOpenSettings,
}: Props) {
  const [query, setQuery] = useState("");
  const [activeIdx, setActiveIdx] = useState(0);

  useEscapeLayer(open, ESCAPE_PRIORITY.PALETTE, onClose);

  useEffect(() => {
    if (open) {
      setQuery("");
      setActiveIdx(0);
    }
  }, [open]);

  const items = useMemo<PaletteItem[]>(() => {
    const list: PaletteItem[] = [
      {
        id: "act:new",
        title: "新建并行任务",
        meta: "⌘N",
        icon: "new",
        run: () => {
          onClose();
          onOpenDispatch();
        },
      },
      {
        id: "act:refresh",
        title: "刷新工作区状态",
        meta: "⌘R",
        icon: "refresh",
        run: () => {
          onClose();
          onRefresh();
        },
      },
      {
        id: "act:settings",
        title: "打开设置",
        meta: "⌘,",
        icon: "settings",
        run: () => {
          onClose();
          onOpenSettings();
        },
      },
    ];
    for (const r of repos) {
      for (const w of r.worktrees) {
        list.push({
          id: `wt:${w.path}`,
          title: w.branch,
          meta: `${r.repo_name} · ${w.dirty_count} 改动`,
          icon: "wt",
          run: () => {
            onSelectWorktree(w.path);
            onClose();
          },
        });
      }
    }
    const q = query.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (item) => item.title.toLowerCase().includes(q) || item.meta.toLowerCase().includes(q)
    );
  }, [repos, query, onClose, onOpenDispatch, onRefresh, onOpenSettings, onSelectWorktree]);

  if (!open) return null;

  return (
    <div className="modal-backdrop" onMouseDown={onClose}>
      <div
        className="palette-card"
        role="dialog"
        aria-modal="true"
        aria-label="快速跳转"
        onMouseDown={(e) => e.stopPropagation()}
      >
        <div className="palette-input-row">
          <Search size={15} className="muted" />
          <input
            type="text"
            className="palette-input"
            autoFocus
            placeholder="搜索分支、仓库或操作…"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIdx(0);
            }}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setActiveIdx((i) => Math.min(items.length - 1, i + 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setActiveIdx((i) => Math.max(0, i - 1));
              } else if (e.key === "Enter" && items[activeIdx]) {
                e.preventDefault();
                items[activeIdx].run();
              }
            }}
          />
          <span className="kbd">ESC</span>
        </div>

        <div className="palette-list">
          {items.length === 0 ? (
            <div className="palette-empty muted">无匹配结果</div>
          ) : (
            items.map((item, idx) => (
              <button
                key={item.id}
                type="button"
                className={`palette-row ${idx === activeIdx ? "active" : ""}`}
                onMouseEnter={() => setActiveIdx(idx)}
                onClick={item.run}
              >
                <span className="palette-row-left">
                  {item.icon === "wt" && <GitBranch size={14} />}
                  {item.icon === "new" && <Plus size={14} />}
                  {item.icon === "refresh" && <RefreshCw size={14} />}
                  {item.icon === "settings" && <Settings size={14} />}
                  <span>{item.title}</span>
                </span>
                <span className="muted mono text-xs">{item.meta}</span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
