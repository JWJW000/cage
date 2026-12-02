import { useEffect, type ReactNode } from "react";
import { X } from "lucide-react";

interface Props {
  title: string;
  onClose: () => void;
  children: ReactNode;
}

export function InspectorDrawer({ title, onClose, children }: Props) {
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      // Let CommandPalette or open MacPopUpButton handle Esc first (LIFO overlay order)
      if (
        document.querySelector(".palette-backdrop") ||
        document.querySelector(".popup-menu")
      ) {
        return;
      }
      e.preventDefault();
      onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  return (
    <aside className="inspector-drawer">
      <div className="inspector-head">
        <span className="truncate">{title}</span>
        <button type="button" className="icon-btn" onClick={onClose} title="关闭检查器 · Esc">
          <X size={14} />
        </button>
      </div>
      <div className="inspector-body">{children}</div>
    </aside>
  );
}
