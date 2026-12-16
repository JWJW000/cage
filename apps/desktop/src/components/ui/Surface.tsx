import { X } from "lucide-react";
import type { ReactNode, RefObject } from "react";
import { Button } from "./Button";

export function Badge({
  tone = "neutral",
  mono = false,
  children,
}: {
  tone?: "neutral" | "accent" | "success" | "danger";
  mono?: boolean;
  children: ReactNode;
}) {
  return (
    <span className={`ui-badge ui-badge-${tone}${mono ? " mono" : ""}`}>
      {children}
    </span>
  );
}

export function DrawerShell({
  title,
  actions,
  subHeader,
  footer,
  onClose,
  testId,
  className = "",
  width,
  containerRef,
  scrollRef,
  children,
}: {
  title: ReactNode;
  actions?: ReactNode;
  subHeader?: ReactNode;
  footer?: ReactNode;
  onClose: () => void;
  testId?: string;
  className?: string;
  width?: number;
  containerRef?: RefObject<HTMLElement | null>;
  scrollRef?: RefObject<HTMLDivElement | null>;
  children: ReactNode;
}) {
  return (
    <aside
      ref={containerRef}
      className={`ui-drawer${className ? ` ${className}` : ""}`}
      style={width ? { width } : undefined}
      data-testid={testId}
    >
      <div className="ui-drawer-header">
        <span className="ui-drawer-title">{title}</span>
        <div className="ui-drawer-actions">
          {actions}
          <Button variant="ghost" size="icon" title="关闭" onClick={onClose}>
            <X size={14} />
          </Button>
        </div>
      </div>
      {subHeader}
      <div ref={scrollRef} className="ui-drawer-scroll">
        {children}
      </div>
      {footer}
    </aside>
  );
}

export function EmptyState({
  icon,
  title,
  actions,
}: {
  icon: ReactNode;
  title: string;
  actions?: ReactNode;
}) {
  return (
    <div className="ui-empty">
      <div className="ui-empty-icon">{icon}</div>
      <div className="ui-empty-title">{title}</div>
      {actions && <div className="ui-empty-actions">{actions}</div>}
    </div>
  );
}
