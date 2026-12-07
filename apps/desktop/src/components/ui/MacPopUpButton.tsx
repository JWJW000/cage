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
  const [highlightedIdx, setHighlightedIdx] = useState<number>(-1);
  const highlightedIdxRef = useRef<number>(-1);
  const wrapRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const itemRefs = useRef<(HTMLButtonElement | null)[]>([]);

  const selectedIdx = Math.max(
    0,
    options.findIndex((o) => o.value === value)
  );
  const updateHighlighted = (next: number) => {
    highlightedIdxRef.current = next;
    setHighlightedIdx(next);
  };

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
    updateHighlighted(selectedIdx);
  }, [open, selectedIdx]);

  useEscapeLayer(open, ESCAPE_PRIORITY.POPUP, () => {
    setOpen(false);
    triggerRef.current?.focus();
  });

  useEffect(() => {
    if (!open || highlightedIdx < 0) return;
    itemRefs.current[highlightedIdx]?.scrollIntoView({ block: "nearest" });
  }, [open, highlightedIdx]);

  useEffect(() => {
    if (!open) return;
    const onOutside = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onNav = (e: KeyboardEvent) => {
      if (e.isComposing || e.keyCode === 229 || options.length === 0) return;
      if (!wrapRef.current?.contains(document.activeElement)) return;
      if (e.key === "ArrowDown") {
        e.preventDefault();
        const base = highlightedIdxRef.current >= 0 ? highlightedIdxRef.current : selectedIdx;
        updateHighlighted((base + 1) % options.length);
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        const base = highlightedIdxRef.current >= 0 ? highlightedIdxRef.current : selectedIdx;
        updateHighlighted((base - 1 + options.length) % options.length);
      } else if (e.key === "Home") {
        e.preventDefault();
        updateHighlighted(0);
      } else if (e.key === "End") {
        e.preventDefault();
        updateHighlighted(options.length - 1);
      } else if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        const curIdx = highlightedIdxRef.current;
        const picked =
          curIdx >= 0 && curIdx < options.length
            ? options[curIdx]
            : options.find((o) => o.value === value);
        if (picked && picked.value !== value) {
          onChange(picked.value);
        }
        setOpen(false);
        triggerRef.current?.focus();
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
  }, [open, onChange, options, selectedIdx, value]);

  const current = options.find((o) => o.value === value)?.label ?? value;

  return (
    <div
      className="popup-wrap"
      ref={wrapRef}
      onBlur={(e) => {
        if (open && e.relatedTarget instanceof Node && !wrapRef.current?.contains(e.relatedTarget)) {
          setOpen(false);
        }
      }}
    >
      <button
        ref={triggerRef}
        type="button"
        className="popup-trigger"
        aria-haspopup="listbox"
        aria-expanded={open}
        style={{ minWidth, maxWidth: "min(340px, 60vw)" }}
        onClick={() => {
          triggerRef.current?.focus();
          setOpen((o) => !o);
        }}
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
          {options.map((opt, idx) => {
            const active = opt.value === value;
            const highlighted = idx === highlightedIdx;
            return (
              <button
                type="button"
                role="option"
                aria-selected={active}
                data-highlighted={highlighted ? "true" : undefined}
                key={opt.value}
                ref={(el) => {
                  itemRefs.current[idx] = el;
                }}
                className={`popup-item${highlighted ? " highlighted" : ""}`}
                onMouseEnter={() => updateHighlighted(idx)}
                onFocus={() => updateHighlighted(idx)}
                onClick={() => {
                  onChange(opt.value);
                  setOpen(false);
                  triggerRef.current?.focus();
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
