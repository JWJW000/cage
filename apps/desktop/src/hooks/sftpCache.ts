import type { SftpEntry } from "../types";

export const MAX_CACHED_DIRS_PER_SESSION = 64;
export const MAX_CACHED_ENTRIES_PER_SESSION = 50_000;

export interface IndexedSftpEntry extends SftpEntry {
  readonly nameLower: string;
}

export interface CachedDirListing {
  cwd: string;
  entries: IndexedSftpEntry[];
  truncated: boolean;
  hasMore: boolean;
  loadedLimit: number;
  nextCursorId: string | null;
  scrollTop: number;
  updatedAt: number;
}

interface SessionSftpStore {
  lastCwd: string | null;
  homeCwd: string | null;
  showHidden: boolean;
  totalEntries: number;
  dirs: Map<string, CachedDirListing>;
}

const sessionStores = new Map<string, SessionSftpStore>();

function getOrCreateStore(sessionId: string): SessionSftpStore {
  let store = sessionStores.get(sessionId);
  if (!store) {
    store = {
      lastCwd: null,
      homeCwd: null,
      showHidden: false,
      totalEntries: 0,
      dirs: new Map(),
    };
    sessionStores.set(sessionId, store);
  }
  return store;
}

export function normalizeRemoteLookupPath(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed || trimmed === ".") return ".";
  if (trimmed === "/") return "/";
  return trimmed.replace(/\/+$/, "") || "/";
}

export function indexSftpEntry(entry: SftpEntry | IndexedSftpEntry): IndexedSftpEntry {
  const lower = entry.name.toLowerCase();
  if ("nameLower" in entry && entry.nameLower === lower) {
    return entry;
  }
  return {
    ...entry,
    nameLower: lower,
  };
}

export function compareSftpEntries(a: IndexedSftpEntry, b: IndexedSftpEntry): number {
  if (a.is_dir !== b.is_dir) return a.is_dir ? -1 : 1;
  if (a.nameLower < b.nameLower) return -1;
  if (a.nameLower > b.nameLower) return 1;
  return a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
}

export function indexAndSortEntries(entries: ReadonlyArray<SftpEntry | IndexedSftpEntry>): IndexedSftpEntry[] {
  const out = entries.map(indexSftpEntry);
  out.sort(compareSftpEntries);
  return out;
}

export function areSftpEntrySlicesEqual(
  a: ReadonlyArray<IndexedSftpEntry>,
  b: ReadonlyArray<IndexedSftpEntry>,
): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    const x = a[i];
    const y = b[i];
    if (
      x.path !== y.path ||
      x.name !== y.name ||
      x.is_dir !== y.is_dir ||
      x.is_symlink !== y.is_symlink ||
      x.size !== y.size ||
      x.permissions !== y.permissions ||
      x.permissions_text !== y.permissions_text ||
      x.mode_octal !== y.mode_octal ||
      x.modified_at !== y.modified_at
    ) {
      return false;
    }
  }
  return true;
}

function enforceStoreBounds(store: SessionSftpStore, pinnedCwd?: string): void {
  while (
    store.dirs.size > MAX_CACHED_DIRS_PER_SESSION ||
    (store.dirs.size > 1 && store.totalEntries > MAX_CACHED_ENTRIES_PER_SESSION)
  ) {
    let victimKey: string | undefined;
    for (const key of store.dirs.keys()) {
      if (key !== pinnedCwd) {
        victimKey = key;
        break;
      }
    }
    if (victimKey === undefined) break;
    const removed = store.dirs.get(victimKey);
    store.dirs.delete(victimKey);
    if (removed) {
      store.totalEntries = Math.max(0, store.totalEntries - removed.entries.length);
    }
  }
}

export function getSessionInitialView(sessionId: string): {
  dir: CachedDirListing | null;
  showHidden: boolean;
} {
  const store = sessionStores.get(sessionId);
  if (!store) return { dir: null, showHidden: false };
  const target = store.lastCwd ?? store.homeCwd;
  if (!target) return { dir: null, showHidden: store.showHidden };
  const cached = store.dirs.get(target) ?? null;
  if (cached) {
    // Touch LRU
    store.dirs.delete(target);
    store.dirs.set(target, cached);
  }
  return { dir: cached, showHidden: store.showHidden };
}

export function setSessionShowHidden(sessionId: string, showHidden: boolean): void {
  const store = getOrCreateStore(sessionId);
  store.showHidden = showHidden;
}

export function setSessionLastCwd(sessionId: string, cwd: string): void {
  const norm = normalizeRemoteLookupPath(cwd);
  if (norm === ".") return;
  const store = getOrCreateStore(sessionId);
  store.lastCwd = norm;
}

export function getCachedDir(sessionId: string, targetPath: string): CachedDirListing | null {
  const store = sessionStores.get(sessionId);
  if (!store) return null;
  const norm = normalizeRemoteLookupPath(targetPath);
  const key = norm === "." ? store.homeCwd : norm;
  if (!key) return null;
  const hit = store.dirs.get(key);
  if (!hit) return null;
  // Touch LRU order
  store.dirs.delete(key);
  store.dirs.set(key, hit);
  return hit;
}

export function putCachedDir(
  sessionId: string,
  input: {
    cwd: string;
    entries: IndexedSftpEntry[];
    truncated: boolean;
    hasMore: boolean;
    loadedLimit: number;
    nextCursorId: string | null;
    scrollTop?: number;
  },
  isHomeAlias = false,
): CachedDirListing {
  const store = getOrCreateStore(sessionId);
  const key = normalizeRemoteLookupPath(input.cwd);
  const cappedEntries =
    input.entries.length > MAX_CACHED_ENTRIES_PER_SESSION
      ? input.entries.slice(0, MAX_CACHED_ENTRIES_PER_SESSION)
      : input.entries;
  const prev = store.dirs.get(key);
  if (prev) {
    store.dirs.delete(key);
    store.totalEntries = Math.max(0, store.totalEntries - prev.entries.length);
  }
  const record: CachedDirListing = {
    cwd: key,
    entries: cappedEntries,
    truncated: input.truncated || cappedEntries.length < input.entries.length,
    hasMore: input.hasMore,
    loadedLimit: input.loadedLimit,
    nextCursorId: input.nextCursorId,
    scrollTop: input.scrollTop ?? prev?.scrollTop ?? 0,
    updatedAt: Date.now(),
  };
  store.dirs.set(key, record);
  store.totalEntries += record.entries.length;
  store.lastCwd = key;
  if (isHomeAlias || store.homeCwd === null) {
    if (isHomeAlias) store.homeCwd = key;
  }
  enforceStoreBounds(store, key);
  return record;
}

export function saveCachedDirScroll(sessionId: string, cwd: string, scrollTop: number): void {
  const store = sessionStores.get(sessionId);
  if (!store) return;
  const key = normalizeRemoteLookupPath(cwd);
  const hit = store.dirs.get(key);
  if (hit) {
    hit.scrollTop = Math.max(0, scrollTop);
  }
}

export function mutateCachedDirEntries(
  sessionId: string,
  cwd: string,
  updater: (prev: IndexedSftpEntry[]) => IndexedSftpEntry[],
): IndexedSftpEntry[] | null {
  const store = sessionStores.get(sessionId);
  if (!store) return null;
  const key = normalizeRemoteLookupPath(cwd);
  const hit = store.dirs.get(key);
  if (!hit) return null;
  const oldLen = hit.entries.length;
  const nextRaw = updater(hit.entries);
  const nextEntries =
    nextRaw.length > MAX_CACHED_ENTRIES_PER_SESSION
      ? nextRaw.slice(0, MAX_CACHED_ENTRIES_PER_SESSION)
      : nextRaw;
  hit.entries = nextEntries;
  hit.loadedLimit = Math.max(hit.loadedLimit, nextEntries.length);
  hit.updatedAt = Date.now();
  store.dirs.delete(key);
  store.dirs.set(key, hit);
  store.totalEntries = Math.max(0, store.totalEntries - oldLen + nextEntries.length);
  enforceStoreBounds(store, key);
  return nextEntries;
}

export function evictCachedPathSubtree(sessionId: string, remotePath: string): void {
  const store = sessionStores.get(sessionId);
  if (!store) return;
  const clean = normalizeRemoteLookupPath(remotePath);
  if (clean === "." || clean === "/") return;
  const prefix = `${clean}/`;
  for (const [key, val] of Array.from(store.dirs.entries())) {
    if (key === clean || key.startsWith(prefix)) {
      store.dirs.delete(key);
      store.totalEntries = Math.max(0, store.totalEntries - val.entries.length);
    }
  }
  if (store.lastCwd && (store.lastCwd === clean || store.lastCwd.startsWith(prefix))) {
    store.lastCwd = store.homeCwd;
  }
}

export function evictSftpSessionCache(sessionId: string): void {
  sessionStores.delete(sessionId);
}
