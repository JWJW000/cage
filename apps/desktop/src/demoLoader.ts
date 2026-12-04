type DemoDataModule = typeof import("./demoData");

let cachedDemoData: DemoDataModule | null = null;
let inflightDemoData: Promise<DemoDataModule> | null = null;

/**
 * Dynamically imports demoData.ts only in `?demo=1` preview mode so production
 * macOS Tauri bundles keep initial main & popover chunks lean.
 */
export function loadDemoData(): Promise<DemoDataModule> {
  if (cachedDemoData) {
    return Promise.resolve(cachedDemoData);
  }
  if (!inflightDemoData) {
    inflightDemoData = import("./demoData").then((mod) => {
      cachedDemoData = mod;
      return mod;
    });
  }
  return inflightDemoData;
}

export function getCachedDemoData(): DemoDataModule | null {
  return cachedDemoData;
}
