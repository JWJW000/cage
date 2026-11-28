import { useState } from "react";
import type { DailyCostRow } from "../types";

function fmtUsd(v: number): string {
  if (v === 0 || v >= 0.01) return `$${v.toFixed(2)}`;
  return `$${v.toFixed(4)}`;
}

interface Props {
  rows: DailyCostRow[];
  avgLabel: string;
  emptyText: string;
  turnsLabel: string;
  cacheLabel: string;
}

export function DailySpendChart({ rows, avgLabel, emptyText, turnsLabel, cacheLabel }: Props) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  if (rows.length === 0) {
    return <p className="muted">{emptyText}</p>;
  }

  const max = Math.max(0.05, ...rows.map((r) => r.usage.cost_usd));
  const avg = rows.reduce((acc, r) => acc + r.usage.cost_usd, 0) / rows.length;
  const avgBottomPct = Math.min(96, Math.max(4, (avg / max) * 100));
  const labelStep = rows.length > 10 ? 2 : 1;
  const hovered = hoverIdx !== null ? rows[hoverIdx] : null;

  return (
    <div style={{ position: "relative" }}>
      {/* Hover detail bar (zero jitter reserved slot) */}
      <div
        style={{
          height: 22,
          marginBottom: 8,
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
            <span className="mono" style={{ color: "var(--amber)", fontWeight: 600 }}>
              {fmtUsd(hovered.usage.cost_usd)}
            </span>
            <span className="muted mono">
              {hovered.usage.turns} {turnsLabel}
            </span>
            <span style={{ color: "var(--green)" }} className="mono">
              {cacheLabel} {fmtUsd(hovered.usage.cache_savings_usd)}
            </span>
          </div>
        ) : (
          <span className="muted mono">
            {avgLabel} {fmtUsd(avg)}/d · Max {fmtUsd(max)}
          </span>
        )}
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "46px 1fr", gap: 8 }}>
        {/* Y-axis ticks */}
        <div
          className="mono muted"
          style={{
            height: 132,
            display: "flex",
            flexDirection: "column",
            justifyContent: "space-between",
            fontSize: 10,
            textAlign: "right",
            paddingRight: 4,
          }}
        >
          <span>{fmtUsd(max)}</span>
          <span>{fmtUsd(max / 2)}</span>
          <span>$0</span>
        </div>

        {/* Plot area */}
        <div>
          <div
            style={{
              position: "relative",
              height: 132,
              display: "flex",
              alignItems: "flex-end",
              gap: 5,
              borderBottom: "1px solid var(--border)",
              paddingBottom: 2,
            }}
            onMouseLeave={() => setHoverIdx(null)}
          >
            {/* Mid gridline */}
            <div
              style={{
                position: "absolute",
                left: 0,
                right: 0,
                top: "50%",
                borderTop: "1px dashed rgba(255,255,255,0.06)",
                pointerEvents: "none",
              }}
            />
            {/* Daily average dashed line */}
            <div
              style={{
                position: "absolute",
                left: 0,
                right: 0,
                bottom: `${avgBottomPct}%`,
                borderTop: "1px dashed rgba(255, 159, 10, 0.45)",
                pointerEvents: "none",
              }}
            />

            {rows.map((r, i) => {
              const h = Math.max(4, Math.round((r.usage.cost_usd / max) * 124));
              const isHovered = hoverIdx === i;
              const dimmed = hoverIdx !== null && !isHovered;
              return (
                <div
                  key={r.date}
                  onMouseEnter={() => setHoverIdx(i)}
                  style={{
                    flex: 1,
                    height: "100%",
                    display: "flex",
                    alignItems: "flex-end",
                    justifyContent: "center",
                    cursor: "pointer",
                  }}
                >
                  <div
                    style={{
                      width: "100%",
                      maxWidth: 24,
                      height: h,
                      borderRadius: "4px 4px 1px 1px",
                      opacity: dimmed ? 0.38 : 1,
                      background: isHovered
                        ? "linear-gradient(180deg, #ff9f0a 0%, rgba(255,159,10,0.45) 100%)"
                        : "linear-gradient(180deg, #38bdf8 0%, rgba(56,189,248,0.32) 100%)",
                      transition: "opacity 0.12s ease, background 0.12s ease",
                    }}
                  />
                </div>
              );
            })}
          </div>

          {/* X-axis dates */}
          <div style={{ display: "flex", gap: 5, marginTop: 6 }}>
            {rows.map((r, i) => (
              <div
                key={r.date}
                className="mono muted"
                style={{
                  flex: 1,
                  textAlign: "center",
                  fontSize: 10,
                }}
              >
                {i % labelStep === 0 || i === rows.length - 1 ? r.date.slice(5) : ""}
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
