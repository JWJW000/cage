import { useEffect, type KeyboardEvent, type RefObject } from "react";

export function clickableRowProps(onActivate: () => void, ariaLabel?: string) {
  return {
    role: "button" as const,
    tabIndex: 0,
    ...(ariaLabel ? { "aria-label": ariaLabel } : {}),
    onKeyDown: (e: KeyboardEvent<HTMLElement>) => {
      if (e.target !== e.currentTarget) return;
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        onActivate();
      }
    },
  };
}

export function checkboxRowProps(
  checked: boolean,
  onToggle: () => void,
  ariaLabel?: string
) {
  return {
    role: "checkbox" as const,
    "aria-checked": checked,
    tabIndex: 0,
    ...(ariaLabel ? { "aria-label": ariaLabel } : {}),
    onKeyDown: (e: KeyboardEvent<HTMLElement>) => {
      if (e.target !== e.currentTarget) return;
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        onToggle();
      }
    },
  };
}

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

let nextFocusTrapId = 1;
const activeFocusTrapStack: number[] = [];

export function useDialogFocusTrap(
  active: boolean,
  containerRef: RefObject<HTMLElement | null>
) {
  useEffect(() => {
    if (!active) return;
    const trapId = nextFocusTrapId++;
    activeFocusTrapStack.push(trapId);
    const prevFocus =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const container = containerRef.current;
    if (container && !container.contains(document.activeElement)) {
      const first = container.querySelector<HTMLElement>(FOCUSABLE_SELECTOR);
      (first ?? container).focus();
    }
    const onKeyDown = (e: globalThis.KeyboardEvent) => {
      if (activeFocusTrapStack[activeFocusTrapStack.length - 1] !== trapId) return;
      if (e.defaultPrevented || e.key !== "Tab" || !container) return;
      const items = Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
      if (items.length === 0) {
        e.preventDefault();
        container.focus();
        return;
      }
      const first = items[0];
      const last = items[items.length - 1];
      if (e.shiftKey) {
        if (document.activeElement === first || !container.contains(document.activeElement)) {
          e.preventDefault();
          last.focus();
        }
      } else if (document.activeElement === last || !container.contains(document.activeElement)) {
        e.preventDefault();
        first.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      const idx = activeFocusTrapStack.lastIndexOf(trapId);
      if (idx >= 0) {
        activeFocusTrapStack.splice(idx, 1);
      }
      if (prevFocus && document.contains(prevFocus)) {
        prevFocus.focus();
      }
    };
  }, [active, containerRef]);
}
