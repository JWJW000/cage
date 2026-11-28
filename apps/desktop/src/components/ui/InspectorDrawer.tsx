import type { ReactNode } from "react";
import { X } from "lucide-react";

interface Props {
  title: string;
  onClose: () => void;
  children: ReactNode;
}

export function InspectorDrawer({ title, onClose, children }: Props) {
  return (
    <aside className="inspector-drawer">
      <div className="inspector-head">
        <span className="truncate">{title}</span>
        <button type="button" className="icon-btn" onClick={onClose} title="关闭检查器 (Esc)">
          <X size={14} />
        </button>
      </div>
      <div className="inspector-body">{children}</div>
    </aside>
  );
}
