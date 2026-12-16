import { useEffect, useRef } from "react";
import { subscribeMenuEvents } from "../api";
import type { BastionSettings, SessionSummary } from "../types";
import { DEFAULT_SETTINGS, IS_MACOS } from "./sessionHelpers";

export interface UseAppShortcutsOptions {
  activeTab: string;
  anyModalOpen: boolean;
  settings?: BastionSettings;
  sessions: SessionSummary[];
  onTogglePalette: () => void;
  onOpenPalette: () => void;
  onToggleSettings: () => void;
  onOpenSettings: () => void;
  onOpenLocalShell: () => Promise<void>;
  onCancelPendingConnect: (pendingId: string) => void;
  onCloseSession: (sessionId: string) => Promise<void>;
  onToggleSplit: () => Promise<void>;
  onSaveSettings: (next: BastionSettings) => Promise<void>;
  onCheckUpdates: (silent?: boolean) => Promise<void>;
  onActivateHostsTab: () => void;
  onSelectSessionTab: (sessionId: string) => void;
}

export function useAppShortcuts(opts: UseAppShortcutsOptions) {
  const optsRef = useRef(opts);
  optsRef.current = opts;

  useEffect(() => {
    const onKeyDown = (ev: KeyboardEvent) => {
      const modPressed = IS_MACOS ? ev.metaKey && !ev.ctrlKey : ev.ctrlKey && !ev.metaKey;
      if (!modPressed || ev.altKey) return;
      const cur = optsRef.current;
      const k = ev.key.toLowerCase();
      if (k === "k") {
        ev.preventDefault();
        cur.onTogglePalette();
      } else if (ev.key === ",") {
        ev.preventDefault();
        cur.onToggleSettings();
      } else if (cur.anyModalOpen) {
        return;
      } else if (k === "t") {
        ev.preventDefault();
        void cur.onOpenLocalShell();
      } else if (k === "w" && cur.activeTab !== "hosts") {
        ev.preventDefault();
        if (cur.activeTab.startsWith("pending-")) {
          cur.onCancelPendingConnect(cur.activeTab);
        } else {
          void cur.onCloseSession(cur.activeTab);
        }
      } else if (k === "d" && cur.activeTab !== "hosts") {
        ev.preventDefault();
        void cur.onToggleSplit();
      } else if (ev.key === "=" || ev.key === "+") {
        ev.preventDefault();
        const base = cur.settings ?? DEFAULT_SETTINGS;
        void cur.onSaveSettings({
          ...base,
          terminal_font_size: Math.min(24, (base.terminal_font_size || 14) + 1),
        });
      } else if (ev.key === "-") {
        ev.preventDefault();
        const base = cur.settings ?? DEFAULT_SETTINGS;
        void cur.onSaveSettings({
          ...base,
          terminal_font_size: Math.max(10, (base.terminal_font_size || 14) - 1),
        });
      } else if (ev.key === "0") {
        ev.preventDefault();
        const base = cur.settings ?? DEFAULT_SETTINGS;
        void cur.onSaveSettings({ ...base, terminal_font_size: 14 });
      } else if (ev.key >= "1" && ev.key <= "9") {
        ev.preventDefault();
        const num = Number.parseInt(ev.key, 10);
        if (num === 1) {
          cur.onActivateHostsTab();
        } else if (cur.sessions.length > 0) {
          const idx =
            num === 9 ? cur.sessions.length - 1 : Math.min(num - 2, cur.sessions.length - 1);
          const target = cur.sessions[idx];
          if (target) {
            cur.onSelectSessionTab(target.session_id);
          }
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  useEffect(() => {
    let cancelled = false;
    let cleanup: (() => void) | undefined;
    void subscribeMenuEvents({
      onOpenSettings: () => optsRef.current.onOpenSettings(),
      onOpenPalette: () => optsRef.current.onOpenPalette(),
      onCloseActiveTab: () => {
        const cur = optsRef.current;
        if (cur.anyModalOpen) return;
        if (cur.activeTab === "hosts") return;
        if (cur.activeTab.startsWith("pending-")) cur.onCancelPendingConnect(cur.activeTab);
        else void cur.onCloseSession(cur.activeTab);
      },
      onCheckUpdates: () => {
        optsRef.current.onOpenSettings();
        void optsRef.current.onCheckUpdates(false);
      },
      onZoom: (delta) => {
        const cur = optsRef.current;
        const base = cur.settings ?? DEFAULT_SETTINGS;
        const nextSize =
          delta === 0
            ? 14
            : Math.max(10, Math.min(24, (base.terminal_font_size || 14) + delta));
        void cur.onSaveSettings({ ...base, terminal_font_size: nextSize });
      },
    })
      .then((fn) => {
        if (cancelled) fn();
        else cleanup = fn;
      })
      .catch(() => {});
    return () => {
      cancelled = true;
      cleanup?.();
    };
  }, []);
}
