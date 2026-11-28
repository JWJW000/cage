import { useEffect, useRef, useState } from "react";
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
  const wrapRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onOutside = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onEsc = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("mousedown", onOutside);
    window.addEventListener("keydown", onEsc);
    return () => {
      window.removeEventListener("mousedown", onOutside);
      window.removeEventListener("keydown", onEsc);
    };
  }, [open]);

  const current = options.find((o) => o.value === value)?.label ?? value;

  return (
    <div className="popup-wrap" ref={wrapRef}>
      <button
        type="button"
        className="popup-trigger"
        style={{ minWidth }}
        onClick={() => setOpen((o) => !o)}
      >
        <span className="truncate">{current}</span>
        <ChevronsUpDown size={12} className="muted" />
      </button>

      {open && (
        <div className="popup-menu">
          {options.map((opt) => (
            <button
              type="button"
              key={opt.value}
              className="popup-item"
              onClick={() => {
                onChange(opt.value);
                setOpen(false);
              }}
            >
              <span style={{ width: 14, display: "inline-flex", justifyContent: "center" }}>
                {opt.value === value && <Check size={12} />}
              </span>
              <span className="truncate">{opt.label}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
