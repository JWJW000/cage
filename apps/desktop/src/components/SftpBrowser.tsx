import { getCurrentWebview } from "@tauri-apps/api/webview";
import {
  ArrowUp,
  Download,
  Eye,
  EyeOff,
  FileCode2,
  Folder,
  FolderPlus,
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
  sftpUpload,
  sftpWriteText,
} from "../api";
import { parseIpcError, type SftpEntry, type SftpTransferProgress } from "../types";
import { Button, ConfirmDialog, Dialog, DrawerShell, TextInput } from "./ui";

interface SftpBrowserProps {
  sessionId: string;
  progress: SftpTransferProgress | null;
  width?: number;
  onCdInTerminal?: (remoteDir: string) => void;
  onNotify: (msg: string, isError?: boolean) => void;
  onClose: () => void;
}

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
  return formatEntryModeOctal(entry);
}

function joinRemote(base: string, name: string): string {
  if (base === "/") return `/${name}`;
  return `${base.replace(/\/+$/, "")}/${name}`;
}

function parentRemote(cwd: string): string {
  const clean = cwd.replace(/\/+$/, "");
  if (!clean || clean === "/") return "/";
  const idx = clean.lastIndexOf("/");
  return idx <= 0 ? "/" : clean.slice(0, idx);
}

const SFTP_DEFAULT_LIMIT = 2000;
const SFTP_LOAD_MORE_STEP = 2000;
const SFTP_MAX_LIMIT = 20000;
const SFTP_ROW_HEIGHT = 34;
const SFTP_OVERSCAN = 8;

const SftpProgressFooter = memo(function SftpProgressFooter({
  progress,
}: {
  progress: SftpTransferProgress | null;
}) {
  if (!progress || progress.done) return null;
  const pct =
    progress.total_bytes > 0
      ? Math.min(100, Math.round((progress.transferred_bytes / progress.total_bytes) * 100))
      : 0;

  return (
    <div className="progress-strip">
      <div style={{ display: "flex", justifyContent: "space-between" }}>
        <span>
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
  entries: SftpEntry[];
  resetKey: string;
  scrollRef: RefObject<HTMLDivElement | null>;
  onOpen: (entry: SftpEntry) => void;
  onCdInTerminal?: (remoteDir: string) => void;
  onDownload: (entry: SftpEntry) => void;
  onChmod: (entry: SftpEntry) => void;
  onRename: (entry: SftpEntry) => void;
  onDelete: (entry: SftpEntry) => void;
}

const SftpVirtualList = memo(function SftpVirtualList({
  entries,
  resetKey,
  scrollRef,
  onOpen,
  onCdInTerminal,
  onDownload,
  onChmod,
  onRename,
  onDelete,
}: SftpVirtualListProps) {
  const [viewportHeight, setViewportHeight] = useState(560);
  const [firstVisibleRow, setFirstVisibleRow] = useState(0);

  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    el.scrollTop = 0;
    setFirstVisibleRow(0);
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
        const nextRow = Math.floor(el.scrollTop / SFTP_ROW_HEIGHT);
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
        {visibleSlice.map((entry) => (
          <div
            key={entry.path}
            className="sftp-row"
            title={`${entry.path} · ${formatEntryModeText(entry)}`}
            data-testid={`sftp-row-${entry.name}`}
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
              {!entry.is_dir && (
                <Button
                  variant="ghost"
                  size="icon"
                  title="下载"
                  onClick={() => onDownload(entry)}
                >
                  <Download size={13} />
                </Button>
              )}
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
          </div>
        ))}
      </div>
    </div>
  );
});

export function SftpBrowser({
  sessionId,
  progress,
  width,
  onCdInTerminal,
  onNotify,
  onClose,
}: SftpBrowserProps) {
  const drawerRef = useRef<HTMLElement | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const cwdRef = useRef(".");
  const requestSeqRef = useRef(0);
  const [cwd, setCwd] = useState(".");
  const [editingPath, setEditingPath] = useState(false);
  const [pathDraft, setPathDraft] = useState("");
  const [entries, setEntries] = useState<SftpEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [truncated, setTruncated] = useState(false);
  const [hasMore, setHasMore] = useState(false);
  const [loadedLimit, setLoadedLimit] = useState(SFTP_DEFAULT_LIMIT);
  const [remoteSearchQuery, setRemoteSearchQuery] = useState<string | null>(null);
  const [searchingRemote, setSearchingRemote] = useState(false);
  const [focusedFilePath, setFocusedFilePath] = useState<string | null>(null);
  const [showHidden, setShowHidden] = useState(false);
  const [filter, setFilter] = useState("");
  const deferredFilter = useDeferredValue(filter);
  const [newFolderOpen, setNewFolderOpen] = useState(false);
  const [newFolderName, setNewFolderName] = useState("");
  const [renaming, setRenaming] = useState<SftpEntry | null>(null);
  const [renameTarget, setRenameTarget] = useState("");
  const [chmodEntry, setChmodEntry] = useState<SftpEntry | null>(null);
  const [chmodValue, setChmodValue] = useState("644");
  const [deletingEntry, setDeletingEntry] = useState<SftpEntry | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [editorFile, setEditorFile] = useState<{
    path: string;
    name: string;
    content: string;
    savedContent: string;
  } | null>(null);
  const [confirmDiscardEditor, setConfirmDiscardEditor] = useState(false);
  const [savingEditor, setSavingEditor] = useState(false);
  const [savedFlag, setSavedFlag] = useState(false);

  cwdRef.current = cwd;

  const loadDir = useCallback(
    async (targetPath: string, limit = SFTP_DEFAULT_LIMIT, isLoadMore = false) => {
      const seq = ++requestSeqRef.current;
      if (isLoadMore) {
        setLoadingMore(true);
      } else {
        setLoading(true);
      }
      try {
        const res = await sftpListDir(sessionId, targetPath, limit);
        if (seq !== requestSeqRef.current) return;
        setCwd(res.cwd);
        setEntries(res.entries);
        setTruncated(Boolean(res.truncated));
        setHasMore(Boolean(res.has_more ?? res.truncated));
        setLoadedLimit(limit);
        setRemoteSearchQuery(null);
        setFocusedFilePath(null);
      } catch (err) {
        if (seq !== requestSeqRef.current) return;
        onNotify(parseIpcError(err).message, true);
      } finally {
        if (seq === requestSeqRef.current) {
          setLoading(false);
          setLoadingMore(false);
        }
      }
    },
    [sessionId, onNotify],
  );

  const runRemoteSearch = useCallback(
    async (overrideQuery?: string) => {
      const q = (overrideQuery ?? filter).trim();
      if (!q) {
        await loadDir(cwdRef.current);
        return;
      }
      const seq = ++requestSeqRef.current;
      setSearchingRemote(true);
      try {
        const res = await sftpSearchDir(sessionId, cwdRef.current, q);
        if (seq !== requestSeqRef.current) return;
        setCwd(res.cwd);
        setEntries(res.entries);
        setTruncated(Boolean(res.truncated));
        setHasMore(Boolean(res.has_more ?? res.truncated));
        setRemoteSearchQuery(res.search_query ?? q);
        setFocusedFilePath(null);
      } catch (err) {
        if (seq !== requestSeqRef.current) return;
        onNotify(parseIpcError(err).message, true);
      } finally {
        if (seq === requestSeqRef.current) {
          setSearchingRemote(false);
        }
      }
    },
    [filter, loadDir, onNotify, sessionId],
  );

  const handleLoadMore = useCallback(() => {
    const nextLimit = Math.min(
      SFTP_MAX_LIMIT,
      Math.max(loadedLimit, entries.length) + SFTP_LOAD_MORE_STEP,
    );
    void loadDir(cwdRef.current, nextLimit, true);
  }, [entries.length, loadDir, loadedLimit]);

  useEffect(() => {
    void loadDir(".");
  }, [loadDir]);

  const uploadLocalPaths = useCallback(
    async (localPaths: string[]) => {
      if (localPaths.length === 0) return;
      const targetDir = cwdRef.current;
      let uploaded = 0;
      for (const localPath of localPaths) {
        const baseName = localPath.replace(/\\/g, "/").split("/").pop() || "upload.bin";
        try {
          await sftpUpload(sessionId, localPath, joinRemote(targetDir, baseName));
          uploaded += 1;
        } catch (err) {
          onNotify(`${baseName}: ${parseIpcError(err).message}`, true);
        }
      }
      if (uploaded > 0) {
        await loadDir(targetDir);
      }
    },
    [sessionId, loadDir, onNotify],
  );

  // Native Finder multi-file drag-and-drop upload into the SFTP drawer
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
    return entries.filter((e) => {
      if (!showHidden && remoteSearchQuery === null && e.name.startsWith(".")) return false;
      if (q && !e.name.toLowerCase().includes(q)) return false;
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
    async (entry: SftpEntry) => {
      if (entry.is_dir) {
        await loadDir(entry.path);
        return;
      }
      try {
        const content = await sftpReadText(sessionId, entry.path);
        setEditorFile({ path: entry.path, name: entry.name, content, savedContent: content });
        setConfirmDiscardEditor(false);
      } catch (err) {
        onNotify(parseIpcError(err).message, true);
      }
    },
    [loadDir, onNotify, sessionId],
  );

  const handleSaveEditor = async () => {
    if (!editorFile) return;
    setSavingEditor(true);
    try {
      await sftpWriteText(sessionId, editorFile.path, editorFile.content);
      setEditorFile((prev) => (prev ? { ...prev, savedContent: prev.content } : prev));
      setSavedFlag(true);
      window.setTimeout(() => setSavedFlag(false), 1200);
      await loadDir(cwd);
    } catch (err) {
      onNotify(parseIpcError(err).message, true);
    } finally {
      setSavingEditor(false);
    }
  };

  const requestCloseEditor = () => {
    if (editorFile && editorFile.content !== editorFile.savedContent) {
      setConfirmDiscardEditor(true);
      return;
    }
    setEditorFile(null);
  };

  const handleUpload = async () => {
    try {
      const multi = await pickLocalFiles();
      if (multi.length > 0) {
        await uploadLocalPaths(multi);
      }
    } catch (err) {
      onNotify(parseIpcError(err).message, true);
    }
  };

  const handleDownload = useCallback(
    async (entry: SftpEntry) => {
      try {
        const savePath = await pickLocalSavePath(entry.name);
        if (!savePath) return;
        await sftpDownload(sessionId, entry.path, savePath);
      } catch (err) {
        onNotify(parseIpcError(err).message, true);
      }
    },
    [onNotify, sessionId],
  );

  const handleRowOpen = useCallback(
    (entry: SftpEntry) => {
      void handleOpenEntry(entry);
    },
    [handleOpenEntry],
  );

  const handleRowDownload = useCallback(
    (entry: SftpEntry) => {
      void handleDownload(entry);
    },
    [handleDownload],
  );

  const handleRowChmod = useCallback((entry: SftpEntry) => {
    setChmodEntry(entry);
    setChmodValue(formatEntryModeOctal(entry));
  }, []);

  const handleRowRename = useCallback((entry: SftpEntry) => {
    setRenaming(entry);
    setRenameTarget(entry.name);
  }, []);

  const handleRowDelete = useCallback((entry: SftpEntry) => {
    setDeletingEntry(entry);
  }, []);

  const handleCreateFolder = async () => {
    const clean = newFolderName.trim();
    if (!clean) return;
    try {
      await sftpMkdir(sessionId, joinRemote(cwd, clean));
      setNewFolderName("");
      setNewFolderOpen(false);
      await loadDir(cwd);
    } catch (err) {
      onNotify(parseIpcError(err).message, true);
    }
  };

  const handleRenameSubmit = async () => {
    if (!renaming || !renameTarget.trim()) return;
    try {
      await sftpRename(sessionId, renaming.path, joinRemote(cwd, renameTarget.trim()));
      setRenaming(null);
      setRenameTarget("");
      await loadDir(cwd);
    } catch (err) {
      onNotify(parseIpcError(err).message, true);
    }
  };

  const handleChmodSubmit = async (explicitOctal?: string) => {
    if (!chmodEntry) return;
    const raw = (explicitOctal ?? chmodValue).trim();
    if (!/^[0-7]{3,4}$/.test(raw)) {
      onNotify("请输入 3 或 4 位八进制权限，如 644、755", true);
      return;
    }
    const mode = Number.parseInt(raw, 8);
    try {
      await sftpChmod(sessionId, chmodEntry.path, mode);
      setChmodEntry(null);
      await loadDir(cwd);
    } catch (err) {
      onNotify(parseIpcError(err).message, true);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deletingEntry) return;
    const target = deletingEntry;
    try {
      await sftpDelete(sessionId, target.path, target.is_dir);
      await loadDir(cwd);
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
    const seq = ++requestSeqRef.current;
    setLoading(true);
    void (async () => {
      try {
        const entry = await sftpStatEntry(sessionId, next);
        if (seq !== requestSeqRef.current) return;
        if (entry.is_dir) {
          await loadDir(entry.path);
        } else {
          setCwd(parentRemote(entry.path));
          setEntries([entry]);
          setTruncated(false);
          setHasMore(false);
          setRemoteSearchQuery(null);
          setFocusedFilePath(entry.path);
          setFilter("");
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
              onClick={() => void handleUpload()}
            >
              <Upload size={14} />
            </Button>
            <Button
              variant="ghost"
              size="icon"
              title={showHidden ? "隐藏点文件" : "显示隐藏文件"}
              onClick={() => setShowHidden((v) => !v)}
            >
              {showHidden ? <Eye size={14} /> : <EyeOff size={14} />}
            </Button>
            <Button variant="ghost" size="icon" title="刷新" onClick={() => void loadDir(cwd)}>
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
                  placeholder={truncated || remoteSearchQuery !== null ? "输入关键词回车搜索" : "筛选"}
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
              ) : truncated ? (
                <div className="sftp-limit-bar" data-testid="sftp-truncated-bar">
                  <span className="mono">已加载 {entries.length.toLocaleString()} 项</span>
                  {hasMore && entries.length < SFTP_MAX_LIMIT && (
                    <button
                      type="button"
                      className="sftp-limit-action"
                      data-testid="sftp-load-more-btn"
                      disabled={loadingMore}
                      onClick={handleLoadMore}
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
        footer={<SftpProgressFooter progress={progress} />}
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
            resetKey={`${cwd}::${remoteSearchQuery ?? ""}`}
            scrollRef={scrollRef}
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
            className="editor-textarea mono"
            value={editorFile.content}
            onChange={(e) => setEditorFile({ ...editorFile, content: e.target.value })}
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
          setEditorFile(null);
        }}
        onClose={() => setConfirmDiscardEditor(false)}
      />
    </>
  );
}
