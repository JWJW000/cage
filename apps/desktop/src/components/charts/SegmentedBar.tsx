import { clickableRowProps } from "../../lib/a11y";

export interface BarSegment {
  id: string;
  label: string;
  value: number;
  color: string;
}

interface Props {
  segments: BarSegment[];
  totalCapacity?: number;
  height?: number;
  highlightId?: string | null;
  onHover?: (id: string | null) => void;
  onSelect?: (id: string) => void;
}

export function SegmentedBar({
  segments,
  totalCapacity,
  height = 14,
  highlightId,
  onHover,
  onSelect,
}: Props) {
  const sum = segments.reduce((a, s) => a + s.value, 0);
  const denom = Math.max(1, totalCapacity ?? sum);
  const activeSegs = segments.filter((s) => s.value > 0);

  return (
    <div
      style={{
        height,
        borderRadius: height >= 14 ? 6 : 999,
        background: "var(--bar-track)",
        padding: 2,
        display: "flex",
        gap: 2,
        overflow: "hidden",
      }}
      onMouseLeave={() => onHover?.(null)}
    >
      {activeSegs.map((seg) => {
        const pct = Math.max(1.8, (seg.value / denom) * 100);
        const dimmed = highlightId && highlightId !== seg.id;
        return (
          <div
            key={seg.id}
            title={seg.label}
            onMouseEnter={() => onHover?.(seg.id)}
            onClick={() => onSelect?.(seg.id)}
            {...(onSelect ? clickableRowProps(() => onSelect(seg.id), seg.label) : {})}
            style={{
              width: `${pct}%`,
              height: "100%",
              borderRadius: height >= 14 ? 4 : 999,
              background: seg.color,
              opacity: dimmed ? 0.35 : 1,
              transition: "opacity 140ms ease, width 300ms cubic-bezier(0.22, 1, 0.36, 1)",
              cursor: onHover || onSelect ? "pointer" : "default",
            }}
          />
        );
      })}
    </div>
  );
}
