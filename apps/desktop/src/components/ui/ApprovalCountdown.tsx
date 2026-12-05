import { useEffect, useState } from "react";

interface Props {
  expiresAt: string;
  compact?: boolean;
  className?: string;
}

function computeRemainingSecs(expiresAt: string): number {
  const ts = Date.parse(expiresAt);
  if (!Number.isFinite(ts)) return 0;
  return Math.max(0, Math.ceil((ts - Date.now()) / 1000));
}

export function ApprovalCountdown({ expiresAt, compact = false, className = "" }: Props) {
  const [remSecs, setRemSecs] = useState<number>(() => computeRemainingSecs(expiresAt));

  useEffect(() => {
    const initial = computeRemainingSecs(expiresAt);
    setRemSecs(initial);
    if (initial <= 0) return;
    const id = window.setInterval(() => {
      const next = computeRemainingSecs(expiresAt);
      setRemSecs(next);
      if (next <= 0) {
        window.clearInterval(id);
      }
    }, 1000);
    return () => window.clearInterval(id);
  }, [expiresAt]);

  if (remSecs <= 0) {
    return <span className={`tag muted mono ${className}`.trim()}>已过期</span>;
  }
  return (
    <span className={`tag ${remSecs <= 15 ? "coral" : "amber"} mono ${className}`.trim()}>
      {compact ? `${remSecs}s` : `剩余 ${remSecs}s`}
    </span>
  );
}
