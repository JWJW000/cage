import { useEffect, useState } from "react";

interface Props {
  expiresAt: string;
  compact?: boolean;
  className?: string;
}

export function ApprovalCountdown({ expiresAt, compact = false, className = "" }: Props) {
  const [remSecs, setRemSecs] = useState<number>(() =>
    Math.max(0, Math.ceil((new Date(expiresAt).getTime() - Date.now()) / 1000))
  );

  useEffect(() => {
    const compute = () =>
      Math.max(0, Math.ceil((new Date(expiresAt).getTime() - Date.now()) / 1000));
    setRemSecs(compute());
    const id = window.setInterval(() => {
      const next = compute();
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
