interface Props {
  ratio: number; // 0..1
  width?: number;
}

export function InlineMeter({ ratio, width = 52 }: Props) {
  const pct = Math.max(3, Math.min(100, Math.round(ratio * 100)));
  const color =
    pct >= 85 ? "var(--coral)" : pct >= 60 ? "var(--amber)" : "var(--emerald)";
  return (
    <div
      style={{
        width,
        height: 4,
        borderRadius: 999,
        background: "var(--bar-track)",
        overflow: "hidden",
        flexShrink: 0,
      }}
    >
      <div
        style={{
          width: `${pct}%`,
          height: "100%",
          borderRadius: 999,
          background: color,
          transition: "width 260ms ease",
        }}
      />
    </div>
  );
}
