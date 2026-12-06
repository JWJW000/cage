import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { Check, ChevronsUpDown } from "lucide-react";
import { ESCAPE_PRIORITY, useEscapeLayer } from "./escapeStack";

export interface PopUpOption {
  value: string;
  label: string;
}

interface Props {
  value: string;
  options: PopUpOption[];
  onChange: (value: string) => void;
  minWidth?: number;
}

export function MacPopUpButton({ value, options, onChange, minWidth = 128 }: Props) {
  const [open, setOpen] = useState(false);
  const [flipUp, setFlipUp] = useState(false);
  const [alignRight, setAlignRight] = useState(false);
  const [maxMenuHeight, setMaxMenuHeight] = useState(260);
  const wrapRef = useRef<HTMLDivElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const selectedItemRef = useRef<HTMLButtonElement>(null);

  useLayoutEffect(() => {
    if (!open || !wrapRef.current) return;
    const rect = wrapRef.current.getBoundingClientRect();
    const spaceBelow = window.innerHeight - rect.bottom - 14;
    const spaceAbove = rect.top - 14;
    const shouldFlip = spaceBelow < 220 && spaceAbove > spaceBelow;
    setFlipUp(shouldFlip);
    const avail = shouldFlip ? spaceAbove : spaceBelow;
    setMaxMenuHeight(Math.max(110, Math.min(260, Math.floor(avail))));
    setAlignRight(rect.left + 260 > window.innerWidth - 12);
  }, [open]);

  useEscapeLayer(open, ESCAPE_PRIORITY.POPUP, () => setOpen(false));

  useEffect(() => {
    if (!open) return;
    selectedItemRef.current?.scrollIntoView({ block: "nearest" });
    const onOutside = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onNav = (e: KeyboardEvent) => {
      if (e.isComposing || e.keyCode === 229 || options.length === 0) return;
      const curIdx = Math.max(
        0,
        options.findIndex((o) => o.value === value)
      );
      if (e.key === "ArrowDown") {
        e.preventDefault();
        const next = options[(curIdx + 1) % options.length];
        if (next) onChange(next.value);
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        const prev = options[(curIdx - 1 + options.length) % options.length];
        if (prev) onChange(prev.value);
      } else if (e.key === "Home") {
        e.preventDefault();
        onChange(options[0].value);
      } else if (e.key === "End") {
        e.preventDefault();
        onChange(options[options.length - 1].value);
      } else if (e.key === "Enter") {
        const activeEl = document.activeElement as HTMLElement | null;
        if (
          activeEl &&
          wrapRef.current?.contains(activeEl) &&
          activeEl.getAttribute("role") === "option"
        ) {
          e.preventDefault();
          activeEl.click();
          return;
        }
        e.preventDefault();
        setOpen(false);
      }
    };
    const onResize = () => setOpen(false);
    window.addEventListener("mousedown", onOutside);
    window.addEventListener("keydown", onNav);
    window.addEventListener("resize", onResize);
    return () => {
      window.removeEventListener("mousedown", onOutside);
      window.removeEventListener("keydown", onNav);
      window.removeEventListener("resize", onResize);
    };
  }, [open, onChange, options, value]);

  const current = options.find((o) => o.value === value)?.label ?? value;

  return (
    <div className="popup-wrap" ref={wrapRef}>
      <button
        type="button"
        className="popup-trigger"
        aria-haspopup="listbox"
        aria-expanded={open}
        style={{ minWidth, maxWidth: "min(340px, 60vw)" }}
        onClick={() => setOpen((o) => !o)}
      >
        <span className="truncate">{current}</span>
        <ChevronsUpDown size={12} className="muted" style={{ flexShrink: 0 }} />
      </button>

      {open && (
        <div
          ref={menuRef}
          role="listbox"
          className={`popup-menu ${flipUp ? "flip-up" : ""} ${alignRight ? "align-right" : ""}`}
          style={{ maxHeight: maxMenuHeight }}
        >
          {options.map((opt) => {
            const active = opt.value === value;
            return (
              <button
                type="button"
                role="option"
                aria-selected={active}
                key={opt.value}
                ref={active ? selectedItemRef : undefined}
                className="popup-item"
                onClick={() => {
                  onChange(opt.value);
                  setOpen(false);
                }}
              >
                <span style={{ width: 14, display: "inline-flex", justifyContent: "center", flexShrink: 0 }}>
                  {active && <Check size={12} />}
                </span>
                <span className="truncate">{opt.label}</span>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
