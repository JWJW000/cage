import { X } from "lucide-react";
import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { Button } from "./Button";

export interface DialogProps {
  open?: boolean;
  onClose: () => void;
  title: ReactNode;
  icon?: ReactNode;
  headerRight?: ReactNode;
  footer?: ReactNode;
  size?: "sm" | "md" | "wide" | "lg";
  flushBody?: boolean;
  testId?: string;
  children: ReactNode;
}

export function Dialog({
  open = true,
  onClose,
  title,
  icon,
  headerRight,
  footer,
  size = "md",
  flushBody = false,
  testId,
  children,
}: DialogProps) {
  const titleId = useId();
  const backdropPressedRef = useRef(false);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="ui-backdrop"
      onMouseDown={(e) => {
        backdropPressedRef.current = e.target === e.currentTarget;
      }}
      onClick={(e) => {
        if (backdropPressedRef.current && e.target === e.currentTarget) {
          onClose();
        }
        backdropPressedRef.current = false;
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className={`ui-dialog ui-dialog-${size}`}
        data-testid={testId}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="ui-dialog-header">
          <div id={titleId} className="ui-dialog-title">
            {icon}
            <span>{title}</span>
          </div>
          <div className="ui-dialog-header-right">
            {headerRight}
            <Button variant="ghost" size="icon" aria-label="关闭" onClick={onClose}>
              <X size={15} />
            </Button>
          </div>
        </div>
        <div className={`ui-dialog-body${flushBody ? " is-flush" : ""}`}>{children}</div>
        {footer && <div className="ui-dialog-footer">{footer}</div>}
      </div>
    </div>
  );
}

export function ConfirmDialog({
  open,
  title,
  detail,
  confirmLabel = "删除",
  danger = true,
  onConfirm,
  onClose,
}: {
  open: boolean;
  title: string;
  detail?: string;
  confirmLabel?: string;
  danger?: boolean;
  onConfirm: () => void | Promise<void>;
  onClose: () => void;
}) {
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open) setBusy(false);
  }, [open]);

  return (
    <Dialog
      open={open}
      onClose={() => {
        if (!busy) onClose();
      }}
      title={title}
      size="sm"
      testId="confirm-dialog"
      footer={
        <>
          <Button variant="secondary" disabled={busy} onClick={onClose}>
            取消
          </Button>
          <Button
            variant={danger ? "danger" : "primary"}
            disabled={busy}
            data-testid="confirm-dialog-submit"
            onClick={() => {
              if (busy) return;
              setBusy(true);
              void Promise.resolve(onConfirm()).finally(() => {
                setBusy(false);
                onClose();
              });
            }}
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      {detail && <div className="mono ui-confirm-detail">{detail}</div>}
    </Dialog>
  );
}
