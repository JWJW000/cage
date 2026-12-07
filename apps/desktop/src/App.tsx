import { lazy, Suspense, useEffect, useState } from "react";
import { ErrorBoundary } from "./components/ui/ErrorBoundary";
import type { ThemeMode } from "./views/SettingsView";

export const APP_VERSION = "0.8.0";

const MenuBarPopover = lazy(() =>
  import("./views/MenuBarPopover").then((m) => ({ default: m.MenuBarPopover }))
);
const MainApp = lazy(() =>
  import("./MainApp").then((m) => ({ default: m.MainApp }))
);

const IS_TAURI = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
const IS_DEMO =
  !IS_TAURI &&
  typeof window !== "undefined" &&
  new URLSearchParams(window.location.search).get("demo") === "1";
const IS_POPOVER =
  typeof window !== "undefined" &&
  new URLSearchParams(window.location.search).get("view") === "popover";

function loadSavedTheme(): ThemeMode {
  if (typeof window === "undefined") return "dark";
  const q = new URLSearchParams(window.location.search).get("theme");
  if (q === "light" || q === "dark" || q === "system") return q;
  const saved = window.localStorage.getItem("cage.theme");
  if (saved === "light" || saved === "dark" || saved === "system") return saved;
  return "dark";
}

function resolveEffectiveTheme(mode: ThemeMode): "dark" | "light" {
  if (mode === "dark" || mode === "light") return mode;
  if (typeof window !== "undefined" && window.matchMedia) {
    return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  return "dark";
}

export default function App() {
  const [theme, setTheme] = useState<ThemeMode>(loadSavedTheme);
  const [effectiveTheme, setEffectiveTheme] = useState<"dark" | "light">(() =>
    resolveEffectiveTheme(loadSavedTheme())
  );

  // Theme application + OS media listener + cross-window storage sync
  useEffect(() => {
    const apply = () => {
      const eff = resolveEffectiveTheme(theme);
      setEffectiveTheme(eff);
      document.documentElement.dataset.theme = eff;
    };
    apply();
    window.localStorage.setItem("cage.theme", theme);
    const onStorage = (e: StorageEvent) => {
      if (e.key === "cage.theme" && (e.newValue === "dark" || e.newValue === "light" || e.newValue === "system")) {
        setTheme(e.newValue);
      }
    };
    window.addEventListener("storage", onStorage);
    if (theme !== "system" || !window.matchMedia) {
      return () => window.removeEventListener("storage", onStorage);
    }
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const listener = () => apply();
    mq.addEventListener("change", listener);
    return () => {
      window.removeEventListener("storage", onStorage);
      mq.removeEventListener("change", listener);
    };
  }, [theme]);

  if (IS_POPOVER) {
    return (
      <ErrorBoundary label="菜单栏弹窗">
        <Suspense
          fallback={
            <div className="popover-shell">
              <div className="skeleton" style={{ height: 74 }} />
              <div className="skeleton" style={{ height: 92 }} />
            </div>
          }
        >
          <MenuBarPopover
            isDemo={IS_DEMO}
            isTauri={IS_TAURI}
            effectiveTheme={effectiveTheme}
            onToggleTheme={() => setTheme(effectiveTheme === "dark" ? "light" : "dark")}
          />
        </Suspense>
      </ErrorBoundary>
    );
  }

  return (
    <ErrorBoundary label="Cage">
      <Suspense
        fallback={
          <div style={{ padding: 24, display: "flex", flexDirection: "column", gap: 12 }}>
            <div className="skeleton" style={{ height: 140 }} />
            <div className="skeleton" style={{ height: 220 }} />
          </div>
        }
      >
        <MainApp
          theme={theme}
          effectiveTheme={effectiveTheme}
          onThemeChange={setTheme}
        />
      </Suspense>
    </ErrorBoundary>
  );
}
