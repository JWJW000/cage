import { type ReactNode } from "react";
import { X } from "lucide-react";
import { ESCAPE_PRIORITY, useEscapeLayer } from "./escapeStack";

interface Props {
  title: string;
  onClose: () => void;
  children: ReactNode;
}

export function InspectorDrawer({ title, onClose, children }: Props) {
  useEscapeLayer(true, ESCAPE_PRIORITY.DRAWER, onClose);

  return (
    <aside className="inspector-drawer">
      <div className="inspector-head">
        <span className="truncate">{title}</span>
        <button
          type="button"
          className="icon-btn"
          onClick={onClose}
          title="关闭检查器 · Esc"
          aria-label="关闭检查器"
        >
          <X size={14} />
        </button>
      </div>
      <div className="inspector-body">{children}</div>
    </aside>
  );
}
