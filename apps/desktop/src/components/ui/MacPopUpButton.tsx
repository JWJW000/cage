import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { Check, ChevronsUpDown } from "lucide-react";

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

  useEffect(() => {
    if (!open) return;
    selectedItemRef.current?.scrollIntoView({ block: "nearest" });
    const onOutside = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onEsc = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setOpen(false);
      }
    };
    const onResize = () => setOpen(false);
    window.addEventListener("mousedown", onOutside);
    window.addEventListener("keydown", onEsc, true);
    window.addEventListener("resize", onResize);
    return () => {
      window.removeEventListener("mousedown", onOutside);
      window.removeEventListener("keydown", onEsc, true);
      window.removeEventListener("resize", onResize);
    };
  }, [open]);

  const current = options.find((o) => o.value === value)?.label ?? value;

  return (
    <div className="popup-wrap" ref={wrapRef}>
      <button
        type="button"
        className="popup-trigger"
        style={{ minWidth, maxWidth: "min(340px, 60vw)" }}
        onClick={() => setOpen((o) => !o)}
      >
        <span className="truncate">{current}</span>
        <ChevronsUpDown size={12} className="muted" style={{ flexShrink: 0 }} />
      </button>

      {open && (
        <div
          ref={menuRef}
          className={`popup-menu ${flipUp ? "flip-up" : ""} ${alignRight ? "align-right" : ""}`}
          style={{ maxHeight: maxMenuHeight }}
        >
          {options.map((opt) => {
            const active = opt.value === value;
            return (
              <button
                type="button"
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
