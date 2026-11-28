interface Props {
  ratio: number; // 0..1
  size?: number;
  strokeWidth?: number;
  color: string;
  centerPrimary: string;
  centerSecondary?: string;
}

export function RingGauge({
  ratio,
  size = 108,
  strokeWidth = 8,
  color,
  centerPrimary,
  centerSecondary,
}: Props) {
  const clamped = Math.max(0, Math.min(1, ratio));
  const r = (size - strokeWidth) / 2;
  const c = 2 * Math.PI * r;
  const offset = c * (1 - clamped);
  const center = size / 2;

  return (
    <div style={{ position: "relative", width: size, height: size, flexShrink: 0 }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
        <circle
          cx={center}
          cy={center}
          r={r}
          fill="none"
          stroke="var(--ring-track)"
          strokeWidth={strokeWidth}
        />
        <circle
          cx={center}
          cy={center}
          r={r}
          fill="none"
          stroke={color}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={c}
          strokeDashoffset={offset}
          transform={`rotate(-90 ${center} ${center})`}
          style={{
            transition: "stroke-dashoffset 680ms cubic-bezier(0.22, 1, 0.36, 1)",
          }}
        />
      </svg>
      <div
        style={{
          position: "absolute",
          inset: 0,
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          justifyContent: "center",
          pointerEvents: "none",
        }}
      >
        <span
          className="mono"
          style={{
            fontSize: size >= 96 ? (centerPrimary.length >= 7 ? 16.5 : 21) : 13,
            fontWeight: 700,
            lineHeight: 1.1,
            color: "var(--ink-primary)",
            letterSpacing: centerPrimary.length >= 7 ? "-0.02em" : undefined,
          }}
        >
          {centerPrimary}
        </span>
        {centerSecondary && (
          <span style={{ fontSize: 11, color: "var(--ink-tertiary)", marginTop: 2 }}>
            {centerSecondary}
          </span>
        )}
      </div>
    </div>
  );
}
