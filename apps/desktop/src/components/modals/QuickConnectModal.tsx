import { Search, Terminal } from "lucide-react";
import {
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import type { CommandSnippet, HostProfile, SessionSummary } from "../../types";

export function QuickConnectModal({
  hosts,
  sessions,
  snippets,
  activeSessionId,
  onSelectHost,
  onQuickConnect,
  onSelectSession,
  onOpenLocalShell,
  onRunSnippet,
  onClose,
}: {
  hosts: HostProfile[];
  sessions: SessionSummary[];
  snippets: CommandSnippet[];
  activeSessionId: string | null;
  onSelectHost: (h: HostProfile) => void;
  onQuickConnect: (spec: string) => void;
  onSelectSession: (sid: string) => void;
  onOpenLocalShell: () => void;
  onRunSnippet: (cmd: string) => void;
  onClose: () => void;
}) {
  const [query, setQuery] = useState("");
  const [idx, setIdx] = useState(0);

  const items = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list: Array<{
      id: string;
      title: string;
      right?: string;
      run: () => void;
    }> = [];

    const isPeerId =
      q.startsWith("peer://") || /^\d{3}[\s-]?\d{3}[\s-]?\d{3}$/.test(q);
    if (
      isPeerId ||
      q.includes("@") ||
      q.includes(".") ||
      q.startsWith("rdp://") ||
      q.startsWith("vnc://") ||
      q.startsWith("stream://") ||
      q.startsWith("ssh://")
    ) {
      list.push({
        id: "__quick__",
        title: query.trim(),
        right: isPeerId
          ? "直连设备"
          : q.startsWith("rdp://")
            ? "RDP"
            : q.startsWith("vnc://")
              ? "VNC"
              : q.startsWith("stream://")
                ? "视频流"
                : "直连",
        run: () => onQuickConnect(query.trim()),
      });
    }

    if (!q || "本地终端 local shell".includes(q)) {
      list.push({
        id: "__local__",
        title: "本地终端",
        run: onOpenLocalShell,
      });
    }

    for (const s of sessions) {
      if (!q || s.label.toLowerCase().includes(q) || s.hostname.toLowerCase().includes(q)) {
        list.push({
          id: `sess:${s.session_id}`,
          title: s.label,
          right: "会话",
          run: () => onSelectSession(s.session_id),
        });
      }
    }

    for (const h of hosts) {
      const proto = (h.protocol || "ssh").toLowerCase();
      if (
        !q ||
        h.name.toLowerCase().includes(q) ||
        h.hostname.toLowerCase().includes(q) ||
        h.username.toLowerCase().includes(q) ||
        proto.includes(q) ||
        h.tags.some((t) => t.toLowerCase().includes(q))
      ) {
        const prefix =
          proto === "stream"
            ? "视频流 · "
            : proto === "rdp"
              ? "RDP · "
              : proto === "vnc"
                ? "VNC · "
                : "";
        const target = h.username ? `${h.username}@${h.hostname}` : h.hostname;
        list.push({
          id: `host:${h.id}`,
          title: h.name,
          right: `${prefix}${target}`,
          run: () => onSelectHost(h),
        });
      }
    }

    if (activeSessionId) {
      for (const sn of snippets) {
        if (!q || sn.name.toLowerCase().includes(q) || sn.command.toLowerCase().includes(q)) {
          list.push({
            id: `snip:${sn.id}`,
            title: sn.name,
            right: "片段",
            run: () => onRunSnippet(sn.command),
          });
        }
      }
    }
    return list.slice(0, 12);
  }, [
    query,
    hosts,
    sessions,
    snippets,
    activeSessionId,
    onQuickConnect,
    onOpenLocalShell,
    onSelectSession,
    onSelectHost,
    onRunSnippet,
  ]);

  const backdropPressedRef = useRef(false);

  useEffect(() => {
    setIdx(0);
  }, [query]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  return (
    <div
      className="ui-backdrop"
      onMouseDown={(e) => {
        backdropPressedRef.current = e.target === e.currentTarget;
      }}
      onClick={(e) => {
        if (backdropPressedRef.current && e.target === e.currentTarget) onClose();
        backdropPressedRef.current = false;
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="快速连接"
        className="palette-card"
        data-testid="quick-connect-palette"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="palette-input-wrap">
          <Search size={16} style={{ color: "var(--text-muted)" }} />
          <input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜索或输入 user@host"
            onKeyDown={(e) => {
              if (e.key === "Escape") onClose();
              else if (e.key === "ArrowDown") {
                e.preventDefault();
                setIdx((i) => (items.length ? (i + 1) % items.length : 0));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setIdx((i) => (items.length ? (i - 1 + items.length) % items.length : 0));
              } else if (e.key === "Enter" && items[idx]) {
                e.preventDefault();
                items[idx].run();
                onClose();
              }
            }}
          />
        </div>
        <div className="palette-list" role="listbox" aria-label="匹配结果">
          {items.length === 0 ? (
            <div style={{ padding: 20, textAlign: "center", color: "var(--text-muted)" }}>
              无匹配项
            </div>
          ) : (
            items.map((item, i) => (
              <button
                key={item.id}
                type="button"
                role="option"
                aria-selected={i === idx}
                className={`palette-item${i === idx ? " selected" : ""}`}
                onMouseEnter={() => setIdx(i)}
                onClick={() => {
                  item.run();
                  onClose();
                }}
              >
                <span style={{ fontWeight: 500, display: "inline-flex", alignItems: "center", gap: 8 }}>
                  <Terminal size={14} style={{ color: "var(--accent)", flexShrink: 0 }} />
                  {item.title}
                </span>
                {item.right && (
                  <span className="mono" style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                    {item.right}
                  </span>
                )}
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
