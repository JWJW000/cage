import { useCallback, useRef, useState, type MouseEvent as ReactMouseEvent } from "react";
import { loadSavedDrawerWidth } from "./sessionHelpers";

export function useDrawerResize() {
  const [drawerWidth, setDrawerWidth] = useState<number>(loadSavedDrawerWidth);
  const [resizingDrawer, setResizingDrawer] = useState(false);
  const sessionBodyRef = useRef<HTMLDivElement | null>(null);

  const startDrawerResize = useCallback(
    (ev: ReactMouseEvent) => {
      ev.preventDefault();
      const startX = ev.clientX;
      const startWidth = drawerWidth;
      setResizingDrawer(true);
      document.body.style.cursor = "col-resize";
      document.body.style.userSelect = "none";

      let latestWidth = startWidth;
      let rafId: number | null = null;
      const applyWidthVar = () => {
        rafId = null;
        sessionBodyRef.current?.style.setProperty("--drawer-width", `${latestWidth}px`);
      };
      const onMove = (e: MouseEvent) => {
        const maxW = Math.min(540, Math.floor(window.innerWidth * 0.52));
        latestWidth = Math.max(280, Math.min(maxW, startWidth + (startX - e.clientX)));
        if (rafId === null) {
          rafId = requestAnimationFrame(applyWidthVar);
        }
      };
      const onUp = () => {
        if (rafId !== null) {
          cancelAnimationFrame(rafId);
          rafId = null;
        }
        sessionBodyRef.current?.style.setProperty("--drawer-width", `${latestWidth}px`);
        setDrawerWidth(latestWidth);
        setResizingDrawer(false);
        document.body.style.cursor = "";
        document.body.style.userSelect = "";
        window.removeEventListener("mousemove", onMove);
        window.removeEventListener("mouseup", onUp);
        try {
          window.localStorage.setItem("bastion.drawerWidth", String(latestWidth));
        } catch {
          // Ignore
        }
      };
      window.addEventListener("mousemove", onMove);
      window.addEventListener("mouseup", onUp);
    },
    [drawerWidth],
  );

  return { drawerWidth, resizingDrawer, sessionBodyRef, startDrawerResize };
}
