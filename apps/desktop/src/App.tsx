import { ErrorBoundary } from "./components/ui/ErrorBoundary";
import { MenuBarPopover } from "./views/MenuBarPopover";
import { WorkbenchApp } from "./views/WorkbenchApp";

function isPopoverWindow(): boolean {
  if (typeof window === "undefined") return false;
  return new URLSearchParams(window.location.search).get("view") === "popover";
}

export function App() {
  if (isPopoverWindow()) {
    return (
      <ErrorBoundary label="托盘面板">
        <MenuBarPopover />
      </ErrorBoundary>
    );
  }

  return (
    <ErrorBoundary label="工作台">
      <WorkbenchApp />
    </ErrorBoundary>
  );
}

export default App;
