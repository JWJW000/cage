import { useRef } from "react";

interface SegOption<T extends string> {
  value: T;
  label: string;
}

interface Props<T extends string> {
  value: T;
  options: SegOption<T>[];
  onChange: (value: T) => void;
}

export function SegmentedControl<T extends string>({ value, options, onChange }: Props<T>) {
  const btnRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const hasActiveMatch = options.some((o) => o.value === value);
  return (
    <div className="seg-control" role="tablist">
      {options.map((opt, idx) => (
        <button
          key={opt.value}
          ref={(el) => {
            btnRefs.current[idx] = el;
          }}
          type="button"
          role="tab"
          tabIndex={opt.value === value || (!hasActiveMatch && idx === 0) ? 0 : -1}
          aria-selected={opt.value === value}
          className={`seg-option ${opt.value === value ? "active" : ""}`}
          onClick={() => onChange(opt.value)}
          onKeyDown={(e) => {
            if (options.length <= 1) return;
            let nextIdx = -1;
            if (e.key === "ArrowRight") nextIdx = (idx + 1) % options.length;
            else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + options.length) % options.length;
            else if (e.key === "Home") nextIdx = 0;
            else if (e.key === "End") nextIdx = options.length - 1;
            if (nextIdx >= 0) {
              e.preventDefault();
              onChange(options[nextIdx].value);
              btnRefs.current[nextIdx]?.focus();
            }
          }}
        >
          {opt.label}
        </button>
      ))}
    </div>
  );
}
