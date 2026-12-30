import { getCurrentWebview } from "@tauri-apps/api/webview";
import {
  ArrowUp,
  Download,
  Eye,
  EyeOff,
  FileCode2,
  Folder,
  FolderPlus,
  FolderUp,
  Loader2,
  Pencil,
  RefreshCw,
  Save,
  Search,
  Shield,
  Terminal,
  Trash2,
  Upload,
} from "lucide-react";
import {
  memo,
  useCallback,
  useDeferredValue,
  useEffect,
  useMemo,
  useRef,
  useState,
  type RefObject,
} from "react";
import {
  isTauriRuntime,
  pickLocalFiles,
  pickLocalFolder,
  pickLocalSavePath,
  sftpChmod,
  sftpDelete,
  sftpDownload,
  sftpListDir,
  sftpMkdir,
  sftpReadText,
  sftpRename,
  sftpSearchDir,
  sftpStatEntry,
  sftpTransferBatch,
  sftpWriteText,
  subscribeSftpProgress,
} from "../api";
import {
  areSftpEntrySlicesEqual,
  compareSftpEntries,
  evictCachedPathSubtree,
  getCachedDir,
  getSessionInitialView,
  indexAndSortEntries,
  indexSftpEntry,
  mutateCachedDirEntries,
  normalizeRemoteLookupPath,
  putCachedDir,
  saveCachedDirScroll,
  setSessionShowHidden,
  type IndexedSftpEntry,
} from "../hooks/sftpCache";
import {
  parseIpcError,
  type SftpBatchItem,
  type SftpEntry,
  type SftpTransferProgress,
} from "../types";
import { Button, ConfirmDialog, Dialog, DrawerShell, TextInput } from "./ui";

interface SftpBrowserProps {
  sessionId: string;
  width?: number;
  onCdInTerminal?: (remoteDir: string) => void;
  onNotify: (msg: string, isError?: boolean) => void;
  onClose: () => void;
}

const utf8Encoder = new TextEncoder();

function fileAccentColor(name: string): string {
  const lower = name.toLowerCase();
  if (lower.endsWith(".sh") || lower.endsWith(".bash") || lower.endsWith(".zsh")) {
    return "var(--green)";
  }
  if (
    lower.endsWith(".yml") ||
    lower.endsWith(".yaml") ||
    lower.endsWith(".json") ||
    lower.endsWith(".toml") ||
    lower.endsWith(".conf") ||
    lower.endsWith(".env") ||
    lower.includes(".env.")
  ) {
    return "var(--amber)";
  }
  return "var(--text-secondary)";
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatUnixMode(mode: number, isDir: boolean, isSymlink: boolean): string {
  const prefix = isSymlink ? "l" : isDir ? "d" : "-";
  const bits: Array<[number, string]> = [
    [0o400, "r"],
    [0o200, "w"],
    [0o100, "x"],
    [0o040, "r"],
    [0o020, "w"],
    [0o010, "x"],
    [0o004, "r"],
    [0o002, "w"],
    [0o001, "x"],
  ];
  let out = prefix;
  for (const [mask, ch] of bits) {
    out += (mode & mask) !== 0 ? ch : "-";
  }
  return out;
}

function formatEntryModeOctal(entry: SftpEntry): string {
  if (typeof entry.permissions === "number") {
    return (entry.permissions & 0o777).toString(8).padStart(3, "0");
  }
  if (entry.mode_octal) {
    return entry.mode_octal.replace(/^0+/, "").padStart(3, "0").slice(-3);
  }
  return "644";
}

function formatEntryModeText(entry: SftpEntry): string {
  if (entry.permissions_text) return entry.permissions_text;
  if (typeof entry.permissions === "string") return entry.permissions;
  if (typeof entry.permissions === "number") {
    return formatUnixMode(entry.permissions, entry.is_dir, entry.is_symlink);
  }
  return formatEntryModeOctal(entry);
}

function joinRemote(base: string, name: string): string {
  const cleanName = name.replace(/^\/+/, "");
  if (base === "/") return `/${cleanName}`;
  return `${base.replace(/\/+$/, "")}/${cleanName}`;
}

function parentRemote(cwd: string): string {
  const clean = cwd.replace(/\/+$/, "");
  if (!clean || clean === "/") return "/";
  const idx = clean.lastIndexOf("/");
  return idx <= 0 ? "/" : clean.slice(0, idx);
}

function baseNameRemote(remotePath: string): string {
  const clean = remotePath.replace(/\/+$/, "");
  if (!clean || clean === "/") return "/";
  const idx = clean.lastIndexOf("/");
  return idx < 0 ? clean : clean.slice(idx + 1);
}

function joinLocalPath(dir: string, name: string): string {
  if (dir === "/") return `/${name}`;
  const sep = dir.includes("\\") && !dir.includes("/") ? "\\" : "/";
  return `${dir.replace(/[\\/]+$/, "")}${sep}${name}`;
}

const SFTP_DEFAULT_LIMIT = 2000;
const SFTP_LOAD_MORE_STEP = 2000;
const SFTP_MAX_LIMIT = 20000;
const SFTP_ROW_HEIGHT = 34;
const SFTP_OVERSCAN = 8;

type ProgressListenerRegistrar = (
  listener: ((p: SftpTransferProgress | null) => void) | null,
) => void;

const SftpProgressFooter = memo(function SftpProgressFooter({
  sessionId,
  registerListener,
}: {
  sessionId: string;
  registerListener: ProgressListenerRegistrar;
}) {
  const [progress, setProgress] = useState<SftpTransferProgress | null>(null);

  useEffect(() => {
    const handleProgress = (p: SftpTransferProgress | null) => {
      if (!p || p.done) {
        setProgress(null);
        return;
      }
      if (p.session_id && p.session_id !== sessionId) return;
      setProgress(p);
    };
    registerListener(handleProgress);
    let cancelled = false;
    let unlisten: (() => void) | undefined;
    void subscribeSftpProgress(sessionId, handleProgress)
      .then((fn) => {
        if (cancelled) fn();
        else unlisten = fn;
      })
      .catch(() => {});
    return () => {
      cancelled = true;
      registerListener(null);
      unlisten?.();
    };
  }, [registerListener, sessionId]);

  if (!progress || progress.done) return null;
  const pct =
    progress.total_bytes > 0
      ? Math.min(100, Math.round((progress.transferred_bytes / progress.total_bytes) * 100))
      : 0;

  return (
    <div className="progress-strip" data-testid="sftp-progress-strip">
      <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
        <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
          {progress.direction === "upload" ? "上传" : "下载"} · {progress.file_name}
        </span>
        <span className="mono">{pct}%</span>
      </div>
      <div className="progress-track">
        <div className="progress-fill" style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
});

interface SftpVirtualListProps {
  entries: IndexedSftpEntry[];
  resetKey: string;
  initialScrollTop: number;
  scrollRef: RefObject<HTMLDivElement | null>;
  onScrollTopChange?: (scrollTop: number) => void;
  onOpen: (entry: IndexedSftpEntry) => void;
  onCdInTerminal?: (remoteDir: string) => void;
  onDownload: (entry: IndexedSftpEntry) => void;
  onChmod: (entry: IndexedSftpEntry) => void;
  onRename: (entry: IndexedSftpEntry) => void;
  onDelete: (entry: IndexedSftpEntry) => void;
}

const SftpVirtualList = memo(function SftpVirtualList({
  entries,
  resetKey,
  initialScrollTop,
  scrollRef,
  onScrollTopChange,
  onOpen,
  onCdInTerminal,
  onDownload,
  onChmod,
  onRename,
  onDelete,
}: SftpVirtualListProps) {
  const [viewportHeight, setViewportHeight] = useState(560);
  const [firstVisibleRow, setFirstVisibleRow] = useState(() =>
    Math.floor(Math.max(0, initialScrollTop) / SFTP_ROW_HEIGHT),
  );
  const [activeActionPath, setActiveActionPath] = useState<string | null>(null);
  const initialScrollTopRef = useRef(initialScrollTop);
  initialScrollTopRef.current = initialScrollTop;
  const onScrollTopChangeRef = useRef(onScrollTopChange);
  onScrollTopChangeRef.current = onScrollTopChange;

  useEffect(() => {
    const el = scrollRef.current;
    setActiveActionPath(null);
    if (!el) return;
    const targetTop = Math.max(0, initialScrollTopRef.current);
    el.scrollTop = targetTop;
    setFirstVisibleRow(Math.floor(targetTop / SFTP_ROW_HEIGHT));
  }, [resetKey, scrollRef]);

  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;

    const updateHeight = () => {
      const h = el.clientHeight;
      if (h > 0) {
        setViewportHeight((prev) => (Math.abs(prev - h) >= SFTP_ROW_HEIGHT / 2 ? h : prev));
      }
    };
    updateHeight();

    let rafId: number | null = null;
    const onScroll = () => {
      if (rafId !== null) return;
      rafId = window.requestAnimationFrame(() => {
        rafId = null;
        const top = el.scrollTop;
        onScrollTopChangeRef.current?.(top);
        const nextRow = Math.floor(top / SFTP_ROW_HEIGHT);
        setFirstVisibleRow((prev) => (prev === nextRow ? prev : nextRow));
      });
    };

    el.addEventListener("scroll", onScroll, { passive: true });
    let ro: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      ro = new ResizeObserver(updateHeight);
      ro.observe(el);
    }

    return () => {
      el.removeEventListener("scroll", onScroll);
      if (rafId !== null) window.cancelAnimationFrame(rafId);
      ro?.disconnect();
    };
  }, [scrollRef]);

  const totalCount = entries.length;
  const totalHeight = totalCount * SFTP_ROW_HEIGHT;
  const visibleRowCount = Math.max(1, Math.ceil(viewportHeight / SFTP_ROW_HEIGHT));
  const maxFirstRow = Math.max(0, totalCount - visibleRowCount);
  const clampedFirstRow = Math.min(firstVisibleRow, maxFirstRow);
  const startIndex = Math.max(0, clampedFirstRow - SFTP_OVERSCAN);
  const endIndex = Math.min(totalCount, clampedFirstRow + visibleRowCount + SFTP_OVERSCAN);
  const visibleSlice = entries.slice(startIndex, endIndex);

  return (
    <div
      className="sftp-list"
      data-testid="sftp-virtual-list"
      style={{ height: totalHeight }}
    >
      <div
        className="sftp-virtual-window"
        style={{ transform: `translateY(${startIndex * SFTP_ROW_HEIGHT}px)` }}
      >
        {visibleSlice.map((entry) => {
          const showActions = activeActionPath === entry.path;
          return (
            <div
              key={entry.path}
              className="sftp-row"
              title={`${entry.path} · ${formatEntryModeText(entry)}`}
              data-testid={`sftp-row-${entry.name}`}
              onMouseEnter={() => setActiveActionPath(entry.path)}
              onMouseMove={() =>
                setActiveActionPath((prev) => (prev === entry.path ? prev : entry.path))
              }
              onMouseLeave={() =>
                setActiveActionPath((prev) => (prev === entry.path ? null : prev))
              }
              onFocusCapture={() => setActiveActionPath(entry.path)}
              onBlurCapture={(e) => {
                if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
                  setActiveActionPath((prev) => (prev === entry.path ? null : prev));
                }
              }}
              onClick={() => onOpen(entry)}
            >
              {entry.is_dir ? (
                <Folder size={15} style={{ color: "var(--accent)", flexShrink: 0 }} />
              ) : (
                <FileCode2
                  size={15}
                  style={{ color: fileAccentColor(entry.name), flexShrink: 0 }}
                />
              )}
              <span className="sftp-name">{entry.name}</span>
              {!entry.is_dir && <span className="sftp-meta mono">{formatSize(entry.size)}</span>}
              {showActions && (
                <div className="sftp-row-actions" onClick={(e) => e.stopPropagation()}>
                  {entry.is_dir && onCdInTerminal && (
                    <Button
                      variant="ghost"
                      size="icon"
                      title="在终端 cd 到此目录"
                      onClick={() => onCdInTerminal(entry.path)}
                    >
                      <Terminal size={12} />
                    </Button>
                  )}
                  <Button
                    variant="ghost"
                    size="icon"
                    title="下载"
                    data-testid={`sftp-download-${entry.name}`}
                    onClick={() => onDownload(entry)}
                  >
                    <Download size={13} />
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon"
                    title="权限"
                    data-testid={`sftp-chmod-${entry.name}`}
                    onClick={() => onChmod(entry)}
                  >
                    <Shield size={12} />
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon"
                    title="重命名"
                    onClick={() => onRename(entry)}
                  >
                    <Pencil size={13} />
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon"
                    title="删除"
                    data-testid={`sftp-delete-${entry.name}`}
                    onClick={() => onDelete(entry)}
                  >
                    <Trash2 size={13} />
                  </Button>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
});

interface LoadDirOptions {
  forceNetwork?: boolean;
  background?: boolean;
}

export function SftpBrowser({
  sessionId,
  width,
  onCdInTerminal,
  onNotify,
  onClose,
}: SftpBrowserProps) {
  const initialSessionView = useMemo(() => getSessionInitialView(sessionId), [sessionId]);
  const drawerRef = useRef<HTMLElement | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const cwdRef = useRef(initialSessionView.dir?.cwd ?? ".");
  const requestSeqRef = useRef(0);
  const progressListenerRef = useRef<((p: SftpTransferProgress | null) => void) | null>(null);
  const editorTextareaRef = useRef<HTMLTextAreaElement | null>(null);
  const editorSavedContentRef = useRef("");
  const savedTimerRef = useRef<number | null>(null);

  const [cwd, setCwd] = useState(() => initialSessionView.dir?.cwd ?? ".");
  const [initialScrollTop, setInitialScrollTop] = useState(
    () => initialSessionView.dir?.scrollTop ?? 0,
  );
  const [viewToken, setViewToken] = useState(0);
  const [editingPath, setEditingPath] = useState(false);
  const [pathDraft, setPathDraft] = useState("");
  const [entries, setEntries] = useState<IndexedSftpEntry[]>(
    () => initialSessionView.dir?.entries ?? [],
  );
  const [loading, setLoading] = useState(() => initialSessionView.dir === null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [truncated, setTruncated] = useState(() => initialSessionView.dir?.truncated ?? false);
  const [hasMore, setHasMore] = useState(() => initialSessionView.dir?.hasMore ?? false);
  const [loadedLimit, setLoadedLimit] = useState(
    () => initialSessionView.dir?.loadedLimit ?? SFTP_DEFAULT_LIMIT,
  );
  const [nextCursorId, setNextCursorId] = useState<string | null>(
    () => initialSessionView.dir?.nextCursorId ?? null,
  );
  const [remoteSearchQuery, setRemoteSearchQuery] = useState<string | null>(null);
  const [searchingRemote, setSearchingRemote] = useState(false);
  const [focusedFilePath, setFocusedFilePath] = useState<string | null>(null);
  const [showHidden, setShowHidden] = useState(() => initialSessionView.showHidden);
  const [filter, setFilter] = useState("");
  const deferredFilter = useDeferredValue(filter);
  const [newFolderOpen, setNewFolderOpen] = useState(false);
  const [newFolderName, setNewFolderName] = useState("");
  const [renaming, setRenaming] = useState<IndexedSftpEntry | null>(null);
  const [renameTarget, setRenameTarget] = useState("");
  const [chmodEntry, setChmodEntry] = useState<IndexedSftpEntry | null>(null);
  const [chmodValue, setChmodValue] = useState("644");
  const [deletingEntry, setDeletingEntry] = useState<IndexedSftpEntry | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [editorFile, setEditorFile] = useState<{
    path: string;
    name: string;
    initialContent: string;
    openRevision: number;
  } | null>(null);
  const [editorDirty, setEditorDirty] = useState(false);
  const [confirmDiscardEditor, setConfirmDiscardEditor] = useState(false);
  const [savingEditor, setSavingEditor] = useState(false);
  const [savedFlag, setSavedFlag] = useState(false);

  cwdRef.current = cwd;
  const entriesRef = useRef(entries);
  entriesRef.current = entries;
  const truncatedRef = useRef(truncated);
  truncatedRef.current = truncated;
  const hasMoreRef = useRef(hasMore);
  hasMoreRef.current = hasMore;
  const remoteSearchRef = useRef(remoteSearchQuery);
  remoteSearchRef.current = remoteSearchQuery;
  const focusedFileRef = useRef(focusedFilePath);
  focusedFileRef.current = focusedFilePath;

  const registerProgressListener = useCallback<ProgressListenerRegistrar>((listener) => {
    progressListenerRef.current = listener;
  }, []);

  const emitProgress = useCallback(
    (p: SftpTransferProgress) => {
      if (p.session_id && p.session_id !== sessionId) return;
      progressListenerRef.current?.(p.done ? null : p);
    },
    [sessionId],
  );

  const clearProgress = useCallback(() => {
    progressListenerRef.current?.(null);
  }, []);

  useEffect(() => {
    return () => {
      if (savedTimerRef.current !== null) {
        window.clearTimeout(savedTimerRef.current);
      }
      if (
        scrollRef.current &&
        remoteSearchRef.current === null &&
        focusedFileRef.current === null
      ) {
        saveCachedDirScroll(sessionId, cwdRef.current, scrollRef.current.scrollTop);
      }
    };
  }, [sessionId]);

  const handleScrollTopChange = useCallback(
    (scrollTop: number) => {
      if (remoteSearchRef.current === null && focusedFileRef.current === null) {
        saveCachedDirScroll(sessionId, cwdRef.current, scrollTop);
      }
    },
    [sessionId],
  );

  const persistCurrentScroll = useCallback(() => {
    if (
      scrollRef.current &&
      remoteSearchRef.current === null &&
      focusedFileRef.current === null
    ) {
      saveCachedDirScroll(sessionId, cwdRef.current, scrollRef.current.scrollTop);
    }
  }, [sessionId]);

  const applyDirDelta = useCallback(
    (targetDir: string, updater: (prev: IndexedSftpEntry[]) => IndexedSftpEntry[]) => {
      const normTarget = normalizeRemoteLookupPath(targetDir);
      const cachedNext = mutateCachedDirEntries(sessionId, normTarget, updater);
      if (normalizeRemoteLookupPath(cwdRef.current) === normTarget) {
        if (focusedFileRef.current !== null || remoteSearchRef.current !== null) {
          setEntries((prev) => updater(prev));
        } else if (cachedNext) {
          setEntries(cachedNext);
          setLoadedLimit((prev) => Math.max(prev, cachedNext.length));
        } else {
          setEntries((prev) => {
            const next = updater(prev);
            putCachedDir(sessionId, {
              cwd: normTarget,
              entries: next,
              truncated: truncatedRef.current,
              hasMore: hasMoreRef.current,
              loadedLimit: Math.max(SFTP_DEFAULT_LIMIT, next.length),
              nextCursorId: null,
            });
            return next;
          });
        }
      }
    },
    [sessionId],
  );

  const loadDir = useCallback(
    async (targetPath: string, limit = SFTP_DEFAULT_LIMIT, opts?: LoadDirOptions) => {
      const forceNetwork = Boolean(opts?.forceNetwork);
      const explicitBackground = Boolean(opts?.background);
      const isHomeAlias = normalizeRemoteLookupPath(targetPath) === ".";

      if (!explicitBackground) {
        persistCurrentScroll();
      }

      if (!forceNetwork && !explicitBackground) {
        const cached = getCachedDir(sessionId, targetPath);
        if (cached) {
          cwdRef.current = cached.cwd;
          setCwd(cached.cwd);
          setEntries(cached.entries);
          setTruncated(cached.truncated);
          setHasMore(cached.hasMore);
          setLoadedLimit(cached.loadedLimit);
          setNextCursorId(cached.nextCursorId);
          setRemoteSearchQuery(null);
          setFocusedFilePath(null);
          setInitialScrollTop(cached.scrollTop);
          setViewToken((t) => t + 1);
          setLoading(false);
          setLoadingMore(false);

          // Silent Stale-While-Revalidate background refresh
          const seq = ++requestSeqRef.current;
          try {
            const res = await sftpListDir(sessionId, cached.cwd, SFTP_DEFAULT_LIMIT, null);
            if (seq !== requestSeqRef.current) return;
            const nextIndexed = indexAndSortEntries(res.entries);
            const nextTruncated = Boolean(res.truncated);
            const nextHasMore = Boolean(res.has_more ?? res.truncated);
            const nextCursor = res.cursor_id ?? null;

            const currentEntries = entriesRef.current;
            // Preserve paginated entries (> 2,000) if first page matches unchanged
            if (
              currentEntries.length > nextIndexed.length &&
              areSftpEntrySlicesEqual(currentEntries.slice(0, nextIndexed.length), nextIndexed)
            ) {
              return;
            }
            const unchanged =
              areSftpEntrySlicesEqual(currentEntries, nextIndexed) &&
              truncatedRef.current === nextTruncated &&
              hasMoreRef.current === nextHasMore;

            putCachedDir(
              sessionId,
              {
                cwd: res.cwd,
                entries: unchanged ? currentEntries : nextIndexed,
                truncated: nextTruncated,
                hasMore: nextHasMore,
                loadedLimit: SFTP_DEFAULT_LIMIT,
                nextCursorId: nextCursor,
              },
              isHomeAlias,
            );
            setNextCursorId(nextCursor);
            if (!unchanged) {
              setCwd(res.cwd);
              setEntries(nextIndexed);
              setTruncated(nextTruncated);
              setHasMore(nextHasMore);
              setLoadedLimit(SFTP_DEFAULT_LIMIT);
            }
          } catch {
            // Silent SWR background revalidate ignores transient errors since cached entries are visible
          }
          return;
        }
      }

      const seq = ++requestSeqRef.current;
      if (!explicitBackground) {
        setLoading(true);
      }
      try {
        const res = await sftpListDir(sessionId, targetPath, limit, null);
        if (seq !== requestSeqRef.current) return;
        const nextIndexed = indexAndSortEntries(res.entries);
        const nextTruncated = Boolean(res.truncated);
        const nextHasMore = Boolean(res.has_more ?? res.truncated);
        const nextCursor = res.cursor_id ?? null;

        if (explicitBackground) {
          const currentEntries = entriesRef.current;
          if (
            currentEntries.length > nextIndexed.length &&
            areSftpEntrySlicesEqual(currentEntries.slice(0, nextIndexed.length), nextIndexed)
          ) {
            return;
          }
          const unchanged =
            areSftpEntrySlicesEqual(currentEntries, nextIndexed) &&
            truncatedRef.current === nextTruncated &&
            hasMoreRef.current === nextHasMore;
          putCachedDir(
            sessionId,
            {
              cwd: res.cwd,
              entries: unchanged ? currentEntries : nextIndexed,
              truncated: nextTruncated,
              hasMore: nextHasMore,
              loadedLimit: limit,
              nextCursorId: nextCursor,
            },
            isHomeAlias,
          );
          setNextCursorId(nextCursor);
          if (!unchanged) {
            setCwd(res.cwd);
            setEntries(nextIndexed);
            setTruncated(nextTruncated);
            setHasMore(nextHasMore);
            setLoadedLimit(limit);
          }
          return;
        }

        const prevCwd = normalizeRemoteLookupPath(cwdRef.current);
        const nextCwdNorm = normalizeRemoteLookupPath(res.cwd);
        const preserveScroll = forceNetwork && prevCwd === nextCwdNorm && scrollRef.current
          ? scrollRef.current.scrollTop
          : 0;

        const saved = putCachedDir(
          sessionId,
          {
            cwd: res.cwd,
            entries: nextIndexed,
            truncated: nextTruncated,
            hasMore: nextHasMore,
            loadedLimit: limit,
            nextCursorId: nextCursor,
            scrollTop: preserveScroll,
          },
          isHomeAlias,
        );

        cwdRef.current = saved.cwd;
        setCwd(saved.cwd);
        setEntries(saved.entries);
        setTruncated(saved.truncated);
        setHasMore(saved.hasMore);
        setLoadedLimit(saved.loadedLimit);
        setNextCursorId(saved.nextCursorId);
        setRemoteSearchQuery(null);
        setFocusedFilePath(null);
        if (!forceNetwork || prevCwd !== nextCwdNorm) {
          setInitialScrollTop(0);
          setViewToken((t) => t + 1);
        }
      } catch (err) {
        if (seq !== requestSeqRef.current) return;
        if (!explicitBackground) {
          onNotify(parseIpcError(err).message, true);
        }
      } finally {
        if (seq === requestSeqRef.current && !explicitBackground) {
          setLoading(false);
          setLoadingMore(false);
        }
      }
    },
    [onNotify, persistCurrentScroll, sessionId],
  );

  useEffect(() => {
    const startView = getSessionInitialView(sessionId);
    if (startView.dir) {
      void loadDir(startView.dir.cwd, SFTP_DEFAULT_LIMIT, { background: true });
    } else {
      void loadDir(".", SFTP_DEFAULT_LIMIT);
    }
  }, [loadDir, sessionId]);

  const runRemoteSearch = useCallback(
    async (overrideQuery?: string) => {
      const q = (overrideQuery ?? filter).trim();
      if (!q) {
        await loadDir(cwdRef.current);
        return;
      }
      persistCurrentScroll();
      const seq = ++requestSeqRef.current;
      setSearchingRemote(true);
      try {
        const res = await sftpSearchDir(sessionId, cwdRef.current, q);
        if (seq !== requestSeqRef.current) return;
        setCwd(res.cwd);
        setEntries(indexAndSortEntries(res.entries));
        setTruncated(Boolean(res.truncated));
        setHasMore(Boolean(res.has_more ?? res.truncated));
        setNextCursorId(null);
        setRemoteSearchQuery(res.search_query ?? q);
        setFocusedFilePath(null);
        setInitialScrollTop(0);
        setViewToken((t) => t + 1);
      } catch (err) {
        if (seq !== requestSeqRef.current) return;
        onNotify(parseIpcError(err).message, true);
      } finally {
        if (seq === requestSeqRef.current) {
          setSearchingRemote(false);
        }
      }
    },
    [filter, loadDir, onNotify, persistCurrentScroll, sessionId],
  );

  const handleLoadMore = useCallback(async () => {
    if (loadingMore) return;
    const targetCwd = cwdRef.current;
    const seq = ++requestSeqRef.current;
    setLoadingMore(true);

    try {
      if (nextCursorId) {
        try {
          const page = await sftpListDir(sessionId, targetCwd, SFTP_LOAD_MORE_STEP, nextCursorId);
          if (seq !== requestSeqRef.current) return;
          const byPath = new Map<string, IndexedSftpEntry>();
          for (const existing of entriesRef.current) {
            byPath.set(existing.path, existing);
          }
          for (const raw of page.entries) {
            if (byPath.size >= SFTP_MAX_LIMIT && !byPath.has(raw.path)) break;
            byPath.set(raw.path, indexSftpEntry(raw));
          }
          const merged = Array.from(byPath.values());
          merged.sort(compareSftpEntries);
          const nextCursor = page.cursor_id ?? null;
          const moreAvailable =
            Boolean(page.has_more ?? page.truncated) && merged.length < SFTP_MAX_LIMIT;
          const nextTruncated = moreAvailable || merged.length > SFTP_DEFAULT_LIMIT;

          putCachedDir(sessionId, {
            cwd: page.cwd || targetCwd,
            entries: merged,
            truncated: nextTruncated,
            hasMore: moreAvailable,
            loadedLimit: merged.length,
            nextCursorId: moreAvailable ? nextCursor : null,
          });
          setEntries(merged);
          setLoadedLimit(merged.length);
          setNextCursorId(moreAvailable ? nextCursor : null);
          setHasMore(moreAvailable);
          setTruncated(nextTruncated);
          return;
        } catch {
          // Cursor expired after idle TTL — fall through seamlessly to limit fetch
          if (seq !== requestSeqRef.current) return;
        }
      }

      const nextLimit = Math.min(
        SFTP_MAX_LIMIT,
        Math.max(loadedLimit, entriesRef.current.length) + SFTP_LOAD_MORE_STEP,
      );
      const res = await sftpListDir(sessionId, targetCwd, nextLimit, null);
      if (seq !== requestSeqRef.current) return;
      const nextIndexed = indexAndSortEntries(res.entries);
      const nextTruncated = Boolean(res.truncated);
      const nextHasMore =
        Boolean(res.has_more ?? res.truncated) && nextIndexed.length < SFTP_MAX_LIMIT;
      const nextCursor = res.cursor_id ?? null;

      putCachedDir(sessionId, {
        cwd: res.cwd,
        entries: nextIndexed,
        truncated: nextTruncated,
        hasMore: nextHasMore,
        loadedLimit: nextLimit,
        nextCursorId: nextCursor,
      });
      setCwd(res.cwd);
      setEntries(nextIndexed);
      setTruncated(nextTruncated);
      setHasMore(nextHasMore);
      setLoadedLimit(nextLimit);
      setNextCursorId(nextCursor);
    } catch (err) {
      if (seq !== requestSeqRef.current) return;
      onNotify(parseIpcError(err).message, true);
    } finally {
      if (seq === requestSeqRef.current) {
        setLoadingMore(false);
      }
    }
  }, [loadedLimit, loadingMore, nextCursorId, onNotify, sessionId]);

  const uploadLocalPaths = useCallback(
    async (localPaths: string[], knownDirectories = false) => {
      if (localPaths.length === 0) return;
      const targetDir = cwdRef.current;
      const items: SftpBatchItem[] = [];
      for (const rawLocal of localPaths) {
        const cleanLocal = rawLocal.replace(/[\\/]+$/, "");
        if (!cleanLocal) continue;
        const baseName = cleanLocal.replace(/\\/g, "/").split("/").pop() || "upload.bin";
        items.push({
          local_path: cleanLocal,
          remote_path: joinRemote(targetDir, baseName),
        });
      }
      if (items.length === 0) return;

      try {
        const batchRes = await sftpTransferBatch(sessionId, "upload", items, emitProgress);
        const nowSec = Math.floor(Date.now() / 1000);
        const normTargetDir = normalizeRemoteLookupPath(targetDir);
        const returnedDirectChildren = new Map<string, IndexedSftpEntry>();
        const returnedNestedRoots = new Set<string>();

        for (const rawEntry of batchRes.entries) {
          const normEntryPath = normalizeRemoteLookupPath(rawEntry.path);
          const entryParent = normalizeRemoteLookupPath(parentRemote(normEntryPath));
          if (entryParent === normTargetDir) {
            returnedDirectChildren.set(normEntryPath, indexSftpEntry(rawEntry));
          } else if (normEntryPath.startsWith(normTargetDir === "/" ? "/" : `${normTargetDir}/`)) {
            const rel = normEntryPath.slice(normTargetDir === "/" ? 1 : normTargetDir.length + 1);
            const topSegment = rel.split("/")[0];
            if (topSegment) {
              returnedNestedRoots.add(joinRemote(normTargetDir, topSegment));
            }
          }
        }

        // Synthesize deterministic top-level entries for any uploaded root item not explicitly returned in `batchRes.entries`
        for (const item of items) {
          const normRemote = normalizeRemoteLookupPath(item.remote_path);
          if (returnedDirectChildren.has(normRemote)) continue;
          if (normalizeRemoteLookupPath(parentRemote(normRemote)) !== normTargetDir) continue;
          const isDir =
            knownDirectories ||
            returnedNestedRoots.has(normRemote) ||
            (items.length === 1 && batchRes.dirs_created > 0 && batchRes.files_transferred !== 1);
          const mode = isDir ? 0o755 : 0o644;
          const name = baseNameRemote(normRemote);
          returnedDirectChildren.set(
            normRemote,
            indexSftpEntry({
              name,
              path: normRemote,
              is_dir: isDir,
              is_symlink: false,
              size: !isDir && items.length === 1 ? batchRes.bytes_transferred : isDir ? 4096 : 0,
              permissions: mode,
              permissions_text: formatUnixMode(mode, isDir, false),
              mode_octal: isDir ? "0755" : "0644",
              modified_at: nowSec,
            }),
          );
        }

        if (returnedDirectChildren.size > 0) {
          applyDirDelta(normTargetDir, (prev) => {
            const byPath = new Map<string, IndexedSftpEntry>();
            for (const e of prev) byPath.set(normalizeRemoteLookupPath(e.path), e);
            for (const [p, e] of returnedDirectChildren) {
              byPath.set(p, e);
              if (e.is_dir) {
                evictCachedPathSubtree(sessionId, p);
              }
            }
            const next = Array.from(byPath.values());
            next.sort(compareSftpEntries);
            return next;
          });
        }
      } catch (err) {
        onNotify(parseIpcError(err).message, true);
      } finally {
        clearProgress();
      }
    },
    [applyDirDelta, clearProgress, emitProgress, onNotify, sessionId],
  );

  // Native Finder multi-file & folder drag-and-drop upload into the SFTP drawer
  useEffect(() => {
    if (!isTauriRuntime()) return;
    let unlisten: (() => void) | undefined;
    let cancelled = false;

    const isInsideDrawer = (pos: { x: number; y: number }): boolean => {
      const el = drawerRef.current;
      if (!el) return false;
      const dpr = window.devicePixelRatio || 1;
      const x = pos.x / dpr;
      const y = pos.y / dpr;
      const rect = el.getBoundingClientRect();
      return x >= rect.left && x <= rect.right && y >= rect.top && y <= rect.bottom;
    };

    void getCurrentWebview()
      .onDragDropEvent((event) => {
        if (cancelled) return;
        const payload = event.payload;
        if (payload.type === "enter" || payload.type === "over") {
          setDragActive(isInsideDrawer(payload.position));
        } else if (payload.type === "leave") {
          setDragActive(false);
        } else if (payload.type === "drop") {
          const hit = isInsideDrawer(payload.position);
          setDragActive(false);
          if (hit && payload.paths.length > 0) {
            void uploadLocalPaths(payload.paths);
          }
        }
      })
      .then((fn) => {
        if (cancelled) fn();
        else unlisten = fn;
      })
      .catch(() => {});

    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, [uploadLocalPaths]);

  const visibleEntries = useMemo(() => {
    if (focusedFilePath !== null) {
      return entries;
    }
    const q = deferredFilter.trim().toLowerCase();
    if (!q && (showHidden || remoteSearchQuery !== null)) {
      return entries;
    }
    return entries.filter((e) => {
      if (!showHidden && remoteSearchQuery === null && e.name.charCodeAt(0) === 46) return false;
      if (q && !e.nameLower.includes(q)) return false;
      return true;
    });
  }, [entries, showHidden, deferredFilter, remoteSearchQuery, focusedFilePath]);

  const crumbs = useMemo(() => {
    if (cwd === "/" || cwd === ".") return [{ label: "/", path: "/" }];
    const parts = cwd.split("/").filter(Boolean);
    const out = [{ label: "/", path: "/" }];
    let acc = "";
    for (const part of parts) {
      acc += `/${part}`;
      out.push({ label: part, path: acc });
    }
    return out;
  }, [cwd]);

  const handleOpenEntry = useCallback(
    async (entry: IndexedSftpEntry) => {
      if (entry.is_dir) {
        await loadDir(entry.path);
        return;
      }
      try {
        const content = await sftpReadText(sessionId, entry.path, entry.size);
        editorSavedContentRef.current = content;
        setEditorDirty(false);
        setEditorFile({
          path: entry.path,
          name: entry.name,
          initialContent: content,
          openRevision: Date.now(),
        });
        setConfirmDiscardEditor(false);
      } catch (err) {
        onNotify(parseIpcError(err).message, true);
      }
    },
    [loadDir, onNotify, sessionId],
  );

  const handleSaveEditor = async () => {
    if (!editorFile) return;
    const currentContent = editorTextareaRef.current?.value ?? editorFile.initialContent;
    setSavingEditor(true);
    try {
      await sftpWriteText(sessionId, editorFile.path, currentContent);
      editorSavedContentRef.current = currentContent;
      setEditorDirty(false);
      setSavedFlag(true);
      if (savedTimerRef.current !== null) window.clearTimeout(savedTimerRef.current);
      savedTimerRef.current = window.setTimeout(() => setSavedFlag(false), 1200);

      const byteSize = utf8Encoder.encode(currentContent).byteLength;
      const nowSec = Math.floor(Date.now() / 1000);
      const targetDir = parentRemote(editorFile.path);
      applyDirDelta(targetDir, (prev) =>
        prev.map((item) =>
          item.path === editorFile.path
            ? { ...item, size: byteSize, modified_at: nowSec }
            : item,
        ),
      );
    } catch (err) {
      onNotify(parseIpcError(err).message, true);
    } finally {
      setSavingEditor(false);
    }
  };

  const requestCloseEditor = () => {
    if (editorFile && editorDirty) {
      const currentContent = editorTextareaRef.current?.value ?? editorFile.initialContent;
      if (currentContent !== editorSavedContentRef.current) {
        setConfirmDiscardEditor(true);
        return;
      }
    }
    setEditorDirty(false);
    setEditorFile(null);
  };

  const handleUploadFiles = async () => {
    try {
      const multi = await pickLocalFiles();
      if (multi.length > 0) {
        await uploadLocalPaths(multi, false);
      }
    } catch (err) {
      onNotify(parseIpcError(err).message, true);
    }
  };

  const handleUploadFolder = async () => {
    try {
      const folder = await pickLocalFolder();
      if (folder) {
        await uploadLocalPaths([folder], true);
      }
    } catch (err) {
      onNotify(parseIpcError(err).message, true);
    }
  };

  const handleDownload = useCallback(
    async (entry: IndexedSftpEntry) => {
      try {
        if (entry.is_dir) {
          const destFolder = await pickLocalFolder();
          if (!destFolder) return;
          const targetLocal = joinLocalPath(destFolder, entry.name);
          await sftpTransferBatch(
            sessionId,
            "download",
            [{ local_path: targetLocal, remote_path: entry.path }],
            emitProgress,
          );
          return;
        }
        const savePath = await pickLocalSavePath(entry.name);
        if (!savePath) return;
        await sftpDownload(sessionId, entry.path, savePath, emitProgress);
      } catch (err) {
        onNotify(parseIpcError(err).message, true);
      } finally {
        clearProgress();
      }
    },
    [clearProgress, emitProgress, onNotify, sessionId],
  );

  const handleRowOpen = useCallback(
    (entry: IndexedSftpEntry) => {
      void handleOpenEntry(entry);
    },
    [handleOpenEntry],
  );

  const handleRowDownload = useCallback(
    (entry: IndexedSftpEntry) => {
      void handleDownload(entry);
    },
    [handleDownload],
  );

  const handleRowChmod = useCallback((entry: IndexedSftpEntry) => {
    setChmodEntry(entry);
    setChmodValue(formatEntryModeOctal(entry));
  }, []);

  const handleRowRename = useCallback((entry: IndexedSftpEntry) => {
    setRenaming(entry);
    setRenameTarget(entry.name);
  }, []);

  const handleRowDelete = useCallback((entry: IndexedSftpEntry) => {
    setDeletingEntry(entry);
  }, []);

  const handleToggleHidden = useCallback(() => {
    setShowHidden((prev) => {
      const next = !prev;
      setSessionShowHidden(sessionId, next);
      return next;
    });
  }, [sessionId]);

  const handleCreateFolder = async () => {
    const clean = newFolderName.trim().replace(/^\/+|\/+$/g, "");
    if (!clean) return;
    const targetDir = cwdRef.current;
    const createdPath = joinRemote(targetDir, clean);
    try {
      await sftpMkdir(sessionId, createdPath);
      setNewFolderName("");
      setNewFolderOpen(false);

      const parentDir = normalizeRemoteLookupPath(parentRemote(createdPath));
      const folderName = baseNameRemote(createdPath);
      const newEntry = indexSftpEntry({
        name: folderName,
        path: createdPath,
        is_dir: true,
        is_symlink: false,
        size: 4096,
        permissions: 0o755,
        permissions_text: "drwxr-xr-x",
        mode_octal: "0755",
        modified_at: Math.floor(Date.now() / 1000),
      });
      applyDirDelta(parentDir, (prev) => {
        const next = prev.filter((e) => e.path !== createdPath);
        next.push(newEntry);
        next.sort(compareSftpEntries);
        return next;
      });
    } catch (err) {
      onNotify(parseIpcError(err).message, true);
    }
  };

  const handleRenameSubmit = async () => {
    if (!renaming || !renameTarget.trim()) return;
    const oldEntry = renaming;
    const targetInput = renameTarget.trim();
    const newPath = targetInput.startsWith("/") ? targetInput : joinRemote(cwdRef.current, targetInput);
    const normNewPath = normalizeRemoteLookupPath(newPath);
    if (normNewPath === normalizeRemoteLookupPath(oldEntry.path)) {
      setRenaming(null);
      setRenameTarget("");
      return;
    }

    try {
      await sftpRename(sessionId, oldEntry.path, normNewPath);
      setRenaming(null);
      setRenameTarget("");

      if (oldEntry.is_dir) {
        evictCachedPathSubtree(sessionId, oldEntry.path);
      }

      const oldParent = normalizeRemoteLookupPath(parentRemote(oldEntry.path));
      const newParent = normalizeRemoteLookupPath(parentRemote(normNewPath));
      const updatedEntry = indexSftpEntry({
        ...oldEntry,
        name: baseNameRemote(normNewPath),
        path: normNewPath,
        modified_at: Math.floor(Date.now() / 1000),
      });

      if (focusedFilePath === oldEntry.path) {
        setFocusedFilePath(normNewPath);
      }

      if (oldParent === newParent) {
        applyDirDelta(oldParent, (prev) => {
          const next = prev.filter((e) => e.path !== oldEntry.path && e.path !== normNewPath);
          next.push(updatedEntry);
          next.sort(compareSftpEntries);
          return next;
        });
      } else {
        applyDirDelta(oldParent, (prev) => prev.filter((e) => e.path !== oldEntry.path));
        applyDirDelta(newParent, (prev) => {
          const next = prev.filter((e) => e.path !== normNewPath);
          next.push(updatedEntry);
          next.sort(compareSftpEntries);
          return next;
        });
      }
    } catch (err) {
      onNotify(parseIpcError(err).message, true);
    }
  };

  const handleChmodSubmit = async (explicitOctal?: string) => {
    if (!chmodEntry) return;
    const target = chmodEntry;
    const raw = (explicitOctal ?? chmodValue).trim();
    if (!/^[0-7]{3,4}$/.test(raw)) {
      onNotify("请输入 3 或 4 位八进制权限，如 644、755", true);
      return;
    }
    const mode = Number.parseInt(raw, 8);
    try {
      await sftpChmod(sessionId, target.path, mode);
      setChmodEntry(null);

      const masked = mode & 0o7777;
      const octal = `0${(masked & 0o777).toString(8).padStart(3, "0")}`;
      const permText = formatUnixMode(masked, target.is_dir, target.is_symlink);
      const targetParent = parentRemote(target.path);
      applyDirDelta(targetParent, (prev) =>
        prev.map((item) =>
          item.path === target.path
            ? {
                ...item,
                permissions: masked,
                permissions_text: permText,
                mode_octal: octal,
              }
            : item,
        ),
      );
    } catch (err) {
      onNotify(parseIpcError(err).message, true);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deletingEntry) return;
    const target = deletingEntry;
    try {
      await sftpDelete(sessionId, target.path, target.is_dir);
      if (target.is_dir) {
        evictCachedPathSubtree(sessionId, target.path);
      }
      const targetParent = parentRemote(target.path);
      applyDirDelta(targetParent, (prev) => prev.filter((item) => item.path !== target.path));
      if (focusedFilePath === target.path) {
        setFocusedFilePath(null);
      }
    } catch (err) {
      onNotify(parseIpcError(err).message, true);
    }
  };

  const startPathEdit = () => {
    setPathDraft(focusedFilePath ?? (cwd === "." ? "/" : cwd));
    setEditingPath(true);
  };

  const submitPathJump = () => {
    const next = pathDraft.trim();
    setEditingPath(false);
    if (!next) return;
    persistCurrentScroll();
    const seq = ++requestSeqRef.current;
    setLoading(true);
    void (async () => {
      try {
        const entry = await sftpStatEntry(sessionId, next);
        if (seq !== requestSeqRef.current) return;
        if (entry.is_dir) {
          await loadDir(entry.path);
        } else {
          const indexed = indexSftpEntry(entry);
          const parent = parentRemote(entry.path);
          cwdRef.current = parent;
          setCwd(parent);
          setEntries([indexed]);
          setTruncated(false);
          setHasMore(false);
          setNextCursorId(null);
          setRemoteSearchQuery(null);
          setFocusedFilePath(entry.path);
          setFilter("");
          setInitialScrollTop(0);
          setViewToken((t) => t + 1);
          setLoading(false);
        }
      } catch {
        if (seq !== requestSeqRef.current) return;
        await loadDir(next);
      }
    })();
  };

  return (
    <>
      <DrawerShell
        title="SFTP"
        testId="sftp-drawer"
        width={width}
        containerRef={drawerRef}
        scrollRef={scrollRef}
        className={dragActive ? "sftp-drop-active" : ""}
        onClose={onClose}
        actions={
          <>
            <Button
              variant="ghost"
              size="icon"
              title="上一级"
              onClick={() => void loadDir(parentRemote(cwd))}
            >
              <ArrowUp size={14} />
            </Button>
            {onCdInTerminal && (
              <Button
                variant="ghost"
                size="icon"
                title="在终端 cd 到此目录"
                data-testid="sftp-cd-terminal-btn"
                onClick={() => onCdInTerminal(cwd)}
              >
                <Terminal size={13} />
              </Button>
            )}
            <Button
              variant="ghost"
              size="icon"
              title="新建目录"
              onClick={() => setNewFolderOpen((v) => !v)}
            >
              <FolderPlus size={14} />
            </Button>
            <Button
              variant="ghost"
              size="icon"
              title="上传文件"
              data-testid="sftp-upload-files-btn"
              onClick={() => void handleUploadFiles()}
            >
              <Upload size={14} />
            </Button>
            <Button
              variant="ghost"
              size="icon"
              title="上传目录"
              data-testid="sftp-upload-folder-btn"
              onClick={() => void handleUploadFolder()}
            >
              <FolderUp size={14} />
            </Button>
            <Button
              variant="ghost"
              size="icon"
              title={showHidden ? "隐藏点文件" : "显示隐藏文件"}
              onClick={handleToggleHidden}
            >
              {showHidden ? <Eye size={14} /> : <EyeOff size={14} />}
            </Button>
            <Button
              variant="ghost"
              size="icon"
              title="刷新"
              onClick={() => void loadDir(cwd, SFTP_DEFAULT_LIMIT, { forceNetwork: true })}
            >
              <RefreshCw size={14} className={loading ? "ui-spin" : undefined} />
            </Button>
          </>
        }
        subHeader={
          <>
            <div
              className="breadcrumb-bar mono"
              onClick={(e) => {
                if (!editingPath && e.target === e.currentTarget) startPathEdit();
              }}
            >
              {editingPath ? (
                <input
                  autoFocus
                  className="breadcrumb-path-input mono"
                  data-testid="sftp-path-input"
                  value={pathDraft}
                  placeholder="/etc/nginx"
                  onFocus={(e) => e.currentTarget.select()}
                  onChange={(e) => setPathDraft(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      submitPathJump();
                    } else if (e.key === "Escape") {
                      e.preventDefault();
                      setEditingPath(false);
                    }
                  }}
                  onBlur={() => setEditingPath(false)}
                />
              ) : (
                <>
                  <div className="breadcrumb-crumbs">
                    {crumbs.map((c, idx) => (
                      <span
                        key={c.path}
                        style={{ display: "inline-flex", alignItems: "center", gap: 2 }}
                      >
                        {idx > 1 && <span style={{ color: "var(--text-muted)" }}>/</span>}
                        <button
                          type="button"
                          className="crumb-btn"
                          onClick={() => void loadDir(c.path)}
                        >
                          {c.label}
                        </button>
                      </span>
                    ))}
                  </div>
                  <button
                    type="button"
                    className="crumb-edit-btn"
                    data-testid="sftp-edit-path-btn"
                    title="输入路径跳转"
                    onClick={startPathEdit}
                  >
                    <Pencil size={11} />
                  </button>
                </>
              )}
            </div>
            <div className="drawer-subheader">
              <div className="sftp-search-row">
                <TextInput
                  leadingIcon={
                    searchingRemote ? (
                      <Loader2 size={13} className="ui-spin" />
                    ) : (
                      <Search size={13} />
                    )
                  }
                  data-testid="sftp-search-input"
                  value={filter}
                  onChange={(e) => {
                    const nextVal = e.target.value;
                    setFilter(nextVal);
                    if (!nextVal.trim() && remoteSearchQuery !== null) {
                      void loadDir(cwdRef.current);
                    }
                  }}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && filter.trim()) {
                      if (truncated || remoteSearchQuery !== null) {
                        e.preventDefault();
                        void runRemoteSearch();
                      }
                    } else if (e.key === "Escape" && remoteSearchQuery !== null) {
                      e.preventDefault();
                      setFilter("");
                      void loadDir(cwdRef.current);
                    }
                  }}
                  placeholder={
                    truncated || remoteSearchQuery !== null ? "输入关键词回车搜索" : "筛选"
                  }
                />
                {(truncated || remoteSearchQuery !== null) && filter.trim() && (
                  <Button
                    variant="secondary"
                    size="sm"
                    data-testid="sftp-remote-search-btn"
                    disabled={searchingRemote}
                    onClick={() => void runRemoteSearch()}
                  >
                    搜索
                  </Button>
                )}
              </div>
              {focusedFilePath !== null ? (
                <div className="sftp-limit-bar" data-testid="sftp-focused-file-bar">
                  <span>已定位文件</span>
                  <button
                    type="button"
                    className="sftp-limit-action"
                    onClick={() => void loadDir(cwd)}
                  >
                    浏览目录
                  </button>
                </div>
              ) : remoteSearchQuery !== null ? (
                <div className="sftp-limit-bar" data-testid="sftp-search-status-bar">
                  <span className="mono">
                    搜索 · {entries.length}
                    {truncated ? "+" : ""} 项
                  </span>
                  <button
                    type="button"
                    className="sftp-limit-action"
                    onClick={() => {
                      setFilter("");
                      void loadDir(cwd);
                    }}
                  >
                    返回列表
                  </button>
                </div>
              ) : truncated || hasMore ? (
                <div className="sftp-limit-bar" data-testid="sftp-truncated-bar">
                  <span className="mono">已加载 {entries.length.toLocaleString()} 项</span>
                  {hasMore && entries.length < SFTP_MAX_LIMIT && (
                    <button
                      type="button"
                      className="sftp-limit-action"
                      data-testid="sftp-load-more-btn"
                      disabled={loadingMore}
                      onClick={() => void handleLoadMore()}
                    >
                      {loadingMore ? "加载中" : "加载更多"}
                    </button>
                  )}
                </div>
              ) : null}
              {newFolderOpen && (
                <div style={{ display: "flex", gap: 6 }}>
                  <TextInput
                    autoFocus
                    value={newFolderName}
                    onChange={(e) => setNewFolderName(e.target.value)}
                    placeholder="目录名"
                    onKeyDown={(e) => {
                      if (e.key === "Enter") void handleCreateFolder();
                      if (e.key === "Escape") setNewFolderOpen(false);
                    }}
                  />
                  <Button variant="primary" size="sm" onClick={() => void handleCreateFolder()}>
                    创建
                  </Button>
                </div>
              )}
              {renaming && (
                <div style={{ display: "flex", gap: 6 }}>
                  <TextInput
                    autoFocus
                    value={renameTarget}
                    onChange={(e) => setRenameTarget(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") void handleRenameSubmit();
                      if (e.key === "Escape") setRenaming(null);
                    }}
                  />
                  <Button variant="primary" size="sm" onClick={() => void handleRenameSubmit()}>
                    确定
                  </Button>
                </div>
              )}
              {chmodEntry && (
                <div className="sftp-chmod-bar" data-testid="sftp-chmod-bar">
                  <div className="sftp-chmod-head">
                    <span className="mono" style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
                      {chmodEntry.name}
                    </span>
                    <span className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                      {formatEntryModeText(chmodEntry)}
                    </span>
                  </div>
                  <div className="sftp-chmod-controls">
                    {["644", "755", "600"].map((preset) => (
                      <Button
                        key={preset}
                        variant={chmodValue === preset ? "secondary" : "ghost"}
                        size="sm"
                        className="mono"
                        onClick={() => {
                          setChmodValue(preset);
                          void handleChmodSubmit(preset);
                        }}
                      >
                        {preset}
                      </Button>
                    ))}
                    <TextInput
                      mono
                      data-testid="sftp-chmod-input"
                      value={chmodValue}
                      onChange={(e) => setChmodValue(e.target.value)}
                      style={{ width: 64, height: 24 }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void handleChmodSubmit();
                        if (e.key === "Escape") setChmodEntry(null);
                      }}
                    />
                    <Button
                      variant="primary"
                      size="sm"
                      data-testid="sftp-chmod-apply"
                      onClick={() => void handleChmodSubmit()}
                    >
                      应用
                    </Button>
                  </div>
                </div>
              )}
            </div>
          </>
        }
        footer={
          <SftpProgressFooter sessionId={sessionId} registerListener={registerProgressListener} />
        }
      >
        {loading && entries.length === 0 ? (
          <div className="sftp-loading">
            <Loader2 size={15} className="ui-spin" />
            <span>加载中</span>
          </div>
        ) : visibleEntries.length === 0 ? (
          <div className="sftp-empty">
            <span>
              {remoteSearchQuery !== null
                ? "无匹配项"
                : filter.trim()
                  ? "未匹配到已加载文件"
                  : "空目录"}
            </span>
            {truncated && filter.trim() && remoteSearchQuery === null && (
              <Button
                variant="secondary"
                size="sm"
                data-testid="sftp-empty-remote-search-btn"
                disabled={searchingRemote}
                onClick={() => void runRemoteSearch()}
              >
                {searchingRemote ? "搜索中" : "在当前目录全量搜索"}
              </Button>
            )}
          </div>
        ) : (
          <SftpVirtualList
            entries={visibleEntries}
            resetKey={`${cwd}::${remoteSearchQuery ?? ""}::${focusedFilePath ?? ""}::${viewToken}`}
            initialScrollTop={initialScrollTop}
            scrollRef={scrollRef}
            onScrollTopChange={handleScrollTopChange}
            onOpen={handleRowOpen}
            onCdInTerminal={onCdInTerminal}
            onDownload={handleRowDownload}
            onChmod={handleRowChmod}
            onRename={handleRowRename}
            onDelete={handleRowDelete}
          />
        )}
      </DrawerShell>

      <ConfirmDialog
        open={Boolean(deletingEntry)}
        title={deletingEntry ? `删除 ${deletingEntry.name}` : "删除"}
        detail={deletingEntry?.path}
        confirmLabel="删除"
        danger
        onConfirm={handleConfirmDelete}
        onClose={() => setDeletingEntry(null)}
      />

      {editorFile && (
        <Dialog
          size="lg"
          onClose={requestCloseEditor}
          title={<span className="mono">{editorFile.path}</span>}
          testId="remote-editor-modal"
          headerRight={
            <Button
              variant="primary"
              size="sm"
              disabled={savingEditor}
              onClick={() => void handleSaveEditor()}
            >
              <Save size={13} />
              {savingEditor ? "保存中" : savedFlag ? "已保存" : "保存"}
            </Button>
          }
        >
          <textarea
            key={`${editorFile.path}::${editorFile.openRevision}`}
            ref={editorTextareaRef}
            className="editor-textarea mono"
            defaultValue={editorFile.initialContent}
            onInput={() => {
              if (!editorDirty) setEditorDirty(true);
            }}
            onKeyDown={(e) => {
              if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
                e.preventDefault();
                void handleSaveEditor();
              }
            }}
          />
        </Dialog>
      )}

      <ConfirmDialog
        open={confirmDiscardEditor}
        title="放弃未保存的更改"
        detail={editorFile?.path}
        confirmLabel="放弃"
        danger
        onConfirm={() => {
          setConfirmDiscardEditor(false);
          setEditorDirty(false);
          setEditorFile(null);
        }}
        onClose={() => setConfirmDiscardEditor(false)}
      />
    </>
  );
}
