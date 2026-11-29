import { memo, useId, useState } from "react";
import type { DailyCostRow } from "../../types";

interface Props {
  rows: DailyCostRow[];
  formatMoney: (usd: number) => string;
  emptyText?: string;
  height?: number;
}

function catmullRomPath(pts: { x: number; y: number }[]): string {
  if (pts.length === 0) return "";
  if (pts.length === 1) return `M ${pts[0].x} ${pts[0].y}`;
  let d = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
  for (let i = 0; i < pts.length - 1; i++) {
    const p0 = pts[Math.max(0, i - 1)];
    const p1 = pts[i];
    const p2 = pts[i + 1];
    const p3 = pts[Math.min(pts.length - 1, i + 2)];
    const cp1x = p1.x + (p2.x - p0.x) / 6;
    const cp1y = p1.y + (p2.y - p0.y) / 6;
    const cp2x = p2.x - (p3.x - p1.x) / 6;
    const cp2y = p2.y - (p3.y - p1.y) / 6;
    d += ` C ${cp1x.toFixed(1)} ${cp1y.toFixed(1)}, ${cp2x.toFixed(1)} ${cp2y.toFixed(1)}, ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}`;
  }
  return d;
}

export const SmoothAreaChart = memo(function SmoothAreaChart({
  rows,
  formatMoney,
  emptyText = "当前窗口暂无本地 AI 消耗记录",
  height = 166,
}: Props) {
  const gradId = useId();
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  if (rows.length === 0) {
    return (
      <div className="muted" style={{ padding: "28px 0", textAlign: "center" }}>
        {emptyText}
      </div>
    );
  }

  const w = 540;
  const padL = 4;
  const padR = 6;
  const padT = 10;
  const padB = 8;
  const plotW = w - padL - padR;
  const plotH = height - padT - padB;

  const maxVal = Math.max(
    0.05,
    ...rows.map((r) => Math.max(r.usage.cost_usd, r.usage.cache_savings_usd * 0.45))
  );
  const avgVal = rows.reduce((acc, r) => acc + r.usage.cost_usd, 0) / rows.length;

  const pts = rows.map((r, i) => {
    const x =
      rows.length === 1 ? padL + plotW / 2 : padL + (i / (rows.length - 1)) * plotW;
    const y = padT + plotH - (r.usage.cost_usd / maxVal) * plotH;
    return { x, y };
  });

  const linePath = catmullRomPath(pts);
  const areaPath = `${linePath} L ${pts[pts.length - 1].x.toFixed(1)} ${(padT + plotH).toFixed(1)} L ${pts[0].x.toFixed(1)} ${(padT + plotH).toFixed(1)} Z`;
  const avgY = padT + plotH - (avgVal / maxVal) * plotH;

  const hovered = hoverIdx !== null ? rows[hoverIdx] : null;
  const hoveredPt = hoverIdx !== null ? pts[hoverIdx] : null;
  const labelIndices = (() => {
    const n = rows.length;
    if (n <= 4) return rows.map((_, i) => i);
    const set = new Set<number>([
      0,
      Math.round((n - 1) / 3),
      Math.round(((n - 1) * 2) / 3),
      n - 1,
    ]);
    return Array.from(set).sort((a, b) => a - b);
  })();

  return (
    <div>
      {/* Fixed-height telemetry slot — zero layout shift */}
      <div
        style={{
          height: 22,
          marginBottom: 6,
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          fontSize: 11.5,
        }}
      >
        {hovered ? (
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <span className="mono" style={{ color: "var(--accent)", fontWeight: 600 }}>
              {hovered.date}
            </span>
            <span className="mono" style={{ fontWeight: 600 }}>
              消耗 {formatMoney(hovered.usage.cost_usd)}
            </span>
            <span className="muted mono">{hovered.usage.turns} 轮</span>
            <span className="mono" style={{ color: "var(--emerald)" }}>
              缓存省 {formatMoney(hovered.usage.cache_savings_usd)}
            </span>
          </div>
        ) : (
          <div className="muted mono" style={{ display: "flex", gap: 12 }}>
            <span>日均 {formatMoney(avgVal)}</span>
            <span>峰值 {formatMoney(maxVal)}</span>
          </div>
        )}
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "48px 1fr", gap: 6 }}>
        <div
          className="mono muted"
          style={{
            height,
            display: "flex",
            flexDirection: "column",
            justifyContent: "space-between",
            fontSize: 10,
            textAlign: "right",
            padding: `${padT - 4}px 2px ${padB - 4}px 0`,
          }}
        >
          <span>{formatMoney(maxVal)}</span>
          <span>{formatMoney(maxVal / 2)}</span>
          <span>0</span>
        </div>

        <div style={{ minWidth: 0 }}>
          <svg
            viewBox={`0 0 ${w} ${height}`}
            style={{ width: "100%", height, display: "block", overflow: "visible" }}
            onMouseLeave={() => setHoverIdx(null)}
            onMouseMove={(e) => {
              const rect = e.currentTarget.getBoundingClientRect();
              const rx = ((e.clientX - rect.left) / rect.width) * w;
              let best = 0;
              let bestDist = Infinity;
              pts.forEach((pt, idx) => {
                const dist = Math.abs(pt.x - rx);
                if (dist < bestDist) {
                  bestDist = dist;
                  best = idx;
                }
              });
              setHoverIdx(best);
            }}
          >
            <defs>
              <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.26" />
                <stop offset="100%" stopColor="var(--accent)" stopOpacity="0" />
              </linearGradient>
            </defs>

            {/* Hairline grid */}
            <line
              x1={padL}
              y1={padT + plotH / 2}
              x2={w - padR}
              y2={padT + plotH / 2}
              stroke="var(--chart-grid)"
              strokeDasharray="2 4"
            />
            <line
              x1={padL}
              y1={padT + plotH}
              x2={w - padR}
              y2={padT + plotH}
              stroke="var(--hairline)"
            />

            {/* Daily average dashed line */}
            <line
              x1={padL}
              y1={avgY}
              x2={w - padR}
              y2={avgY}
              stroke="var(--amber)"
              strokeOpacity="0.48"
              strokeDasharray="3 4"
            />

            {/* Smooth Area + Line */}
            {rows.length > 1 && <path d={areaPath} fill={`url(#${gradId})`} />}
            <path
              d={linePath}
              fill="none"
              stroke="var(--accent)"
              strokeWidth="2"
              strokeLinecap="round"
            />

            {/* Hover crosshair & glowing node */}
            {hoveredPt && (
              <>
                <line
                  x1={hoveredPt.x}
                  y1={padT}
                  x2={hoveredPt.x}
                  y2={padT + plotH}
                  stroke="var(--border-strong)"
                  strokeWidth="1"
                />
                <circle cx={hoveredPt.x} cy={hoveredPt.y} r="7" fill="var(--accent)" opacity="0.22" />
                <circle cx={hoveredPt.x} cy={hoveredPt.y} r="3.5" fill="var(--accent)" />
              </>
            )}
          </svg>

          <div style={{ display: "flex", justifyContent: "space-between", marginTop: 6, gap: 8 }}>
            {labelIndices.map((idx) => (
              <span
                key={rows[idx].date}
                className="mono muted"
                style={{ fontSize: 10, whiteSpace: "nowrap" }}
              >
                {rows[idx].date.slice(5)}
              </span>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
});
