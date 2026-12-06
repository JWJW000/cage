import { useEffect, useMemo, useRef, useState } from "react";
import { Search } from "lucide-react";
import { ESCAPE_PRIORITY, useEscapeLayer } from "./ui/escapeStack";
import { useDialogFocusTrap } from "../lib/a11y";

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
  const boxRef = useRef<HTMLDivElement>(null);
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
    if (!open) return;
    setQuery("");
    setSelected(0);
    const t = window.setTimeout(() => inputRef.current?.focus(), 10);
    return () => window.clearTimeout(t);
  }, [open]);

  useDialogFocusTrap(open, boxRef);
  useEscapeLayer(open, ESCAPE_PRIORITY.PALETTE, onClose);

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
      <div
        ref={boxRef}
        className="palette-box"
        role="dialog"
        aria-modal="true"
        aria-label="命令面板"
        onClick={(e) => e.stopPropagation()}
        onKeyDown={(e) => {
          if (e.nativeEvent.isComposing || e.keyCode === 229) return;
          if (e.key === "ArrowDown") {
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
          } else if (e.key === "Tab" && boxRef.current) {
            const focusables = Array.from(
              boxRef.current.querySelectorAll<HTMLElement>(
                'input:not([disabled]), button:not([disabled]), [tabindex]:not([tabindex="-1"])'
              )
            );
            if (focusables.length === 0) return;
            const idx = focusables.indexOf(document.activeElement as HTMLElement);
            e.preventDefault();
            const nextIdx = e.shiftKey
              ? (idx <= 0 ? focusables.length - 1 : idx - 1)
              : (idx + 1) % focusables.length;
            focusables[nextIdx]?.focus();
          }
        }}
      >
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
                onFocus={() => setSelected(idx)}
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
