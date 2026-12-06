import { useEffect, useRef } from "react";

export const ESCAPE_PRIORITY = {
  FULLSCREEN: 100,
  DRAWER: 105,
  MODAL: 110,
  PALETTE: 120,
  POPUP: 130,
} as const;

interface EscapeEntry {
  id: number;
  priority: number;
  handler: () => void;
}

let nextId = 1;
const stack: EscapeEntry[] = [];
let listenerAttached = false;

function handleGlobalKeyDown(e: KeyboardEvent) {
  if (e.isComposing || e.keyCode === 229 || e.key !== "Escape" || stack.length === 0) return;
  let bestIdx = -1;
  let bestPriority = -Infinity;
  for (let i = 0; i < stack.length; i++) {
    // >= ensures LIFO within equal priority
    if (stack[i].priority >= bestPriority) {
      bestPriority = stack[i].priority;
      bestIdx = i;
    }
  }
  if (bestIdx >= 0) {
    e.preventDefault();
    e.stopImmediatePropagation();
    const entry = stack[bestIdx];
    entry.handler();
  }
}

function ensureListener() {
  if (!listenerAttached && typeof window !== "undefined") {
    window.addEventListener("keydown", handleGlobalKeyDown, true);
    listenerAttached = true;
  }
}

export function useEscapeLayer(active: boolean, priority: number, onEscape: () => void) {
  const fnRef = useRef(onEscape);
  fnRef.current = onEscape;

  useEffect(() => {
    if (!active) return;
    ensureListener();
    const id = nextId++;
    stack.push({
      id,
      priority,
      handler: () => fnRef.current(),
    });
    return () => {
      const idx = stack.findIndex((item) => item.id === id);
      if (idx >= 0) stack.splice(idx, 1);
    };
  }, [active, priority]);
}
