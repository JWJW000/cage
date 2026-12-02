import { useEffect, useMemo, useRef, useState } from "react";
import { Search } from "lucide-react";

export interface PaletteAction {
  id: string;
  label: string;
  meta?: string;
  keywords?: string;
  run: () => void;
}

interface Props {
  open: boolean;
  onClose: () => void;
  actions: PaletteAction[];
  placeholder: string;
  emptyText: string;
}

export function CommandPalette({ open, onClose, actions, placeholder, emptyText }: Props) {
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const itemRefs = useRef<(HTMLButtonElement | null)[]>([]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return actions;
    return actions.filter(
      (a) =>
        a.label.toLowerCase().includes(q) ||
        (a.meta ?? "").toLowerCase().includes(q) ||
        (a.keywords ?? "").toLowerCase().includes(q)
    );
  }, [actions, query]);

  useEffect(() => {
    if (open) {
      setQuery("");
      setSelected(0);
      setTimeout(() => inputRef.current?.focus(), 10);
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onGlobalKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", onGlobalKey);
    return () => window.removeEventListener("keydown", onGlobalKey);
  }, [open, onClose]);

  useEffect(() => {
    if (selected >= filtered.length) {
      setSelected(0);
    }
  }, [filtered.length, selected]);

  useEffect(() => {
    if (!open) return;
    itemRefs.current[selected]?.scrollIntoView({ block: "nearest" });
  }, [open, selected]);

  if (!open) return null;

  return (
    <div className="palette-backdrop" onClick={onClose}>
      <div className="palette-box" onClick={(e) => e.stopPropagation()}>
        <div className="palette-input-wrap">
          <Search size={15} className="muted" />
          <input
            ref={inputRef}
            className="palette-input"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelected(0);
            }}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                e.preventDefault();
                onClose();
              } else if (e.key === "ArrowDown") {
                e.preventDefault();
                setSelected((s) => (filtered.length ? (s + 1) % filtered.length : 0));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setSelected((s) =>
                  filtered.length ? (s - 1 + filtered.length) % filtered.length : 0
                );
              } else if (e.key === "Enter" && filtered[selected]) {
                e.preventDefault();
                filtered[selected].run();
                onClose();
              }
            }}
            placeholder={placeholder}
          />
          <span className="kbd">Esc</span>
        </div>

        <div className="palette-list">
          {filtered.length === 0 ? (
            <div className="muted" style={{ padding: "18px 12px", textAlign: "center" }}>
              {emptyText}
            </div>
          ) : (
            filtered.map((a, idx) => (
              <button
                key={a.id}
                ref={(el) => {
                  itemRefs.current[idx] = el;
                }}
                className={`palette-item ${idx === selected ? "selected" : ""}`}
                onMouseEnter={() => setSelected(idx)}
                onClick={() => {
                  a.run();
                  onClose();
                }}
              >
                <span className="truncate">{a.label}</span>
                {a.meta && (
                  <span className="muted mono" style={{ fontSize: 11, flexShrink: 0 }}>
                    {a.meta}
                  </span>
                )}
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
