import {
  ArrowUp,
  Download,
  Eye,
  EyeOff,
  FileCode2,
  Folder,
  FolderPlus,
  Pencil,
  RefreshCw,
  Save,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  pickLocalFile,
  pickLocalSavePath,
  sftpDelete,
  sftpDownload,
  sftpListDir,
  sftpMkdir,
  sftpReadText,
  sftpRename,
  sftpUpload,
  sftpWriteText,
} from "../api";
import type { SftpEntry, SftpTransferProgress } from "../types";

interface SftpBrowserProps {
  sessionId: string;
  progress: SftpTransferProgress | null;
  onNotify: (msg: string, isError?: boolean) => void;
  onClose: () => void;
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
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

export function SftpBrowser({ sessionId, progress, onNotify, onClose }: SftpBrowserProps) {
  const [cwd, setCwd] = useState(".");
  const [entries, setEntries] = useState<SftpEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [showHidden, setShowHidden] = useState(false);
  const [filter, setFilter] = useState("");
  const [newFolderOpen, setNewFolderOpen] = useState(false);
  const [newFolderName, setNewFolderName] = useState("");
  const [renaming, setRenaming] = useState<SftpEntry | null>(null);
  const [renameTarget, setRenameTarget] = useState("");
  const [editorFile, setEditorFile] = useState<{ path: string; name: string; content: string } | null>(
    null,
  );
  const [savingEditor, setSavingEditor] = useState(false);

  const loadDir = useCallback(
    async (targetPath: string) => {
      setLoading(true);
      try {
        const res = await sftpListDir(sessionId, targetPath);
        setCwd(res.cwd);
        setEntries(res.entries);
      } catch (err) {
        onNotify(String(err), true);
      } finally {
        setLoading(false);
      }
    },
    [sessionId, onNotify],
  );

  useEffect(() => {
    void loadDir(".");
  }, [loadDir]);

  const visibleEntries = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return entries.filter((e) => {
      if (!showHidden && e.name.startsWith(".")) return false;
      if (q && !e.name.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [entries, showHidden, filter]);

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

  const handleOpenEntry = async (entry: SftpEntry) => {
    if (entry.is_dir) {
      await loadDir(entry.path);
      return;
    }
    try {
      const content = await sftpReadText(sessionId, entry.path);
      setEditorFile({ path: entry.path, name: entry.name, content });
    } catch (err) {
      onNotify(String(err), true);
    }
  };

  const handleSaveEditor = async () => {
    if (!editorFile) return;
    setSavingEditor(true);
    try {
      await sftpWriteText(sessionId, editorFile.path, editorFile.content);
      onNotify(`已保存 ${editorFile.name}`);
      await loadDir(cwd);
    } catch (err) {
      onNotify(String(err), true);
    } finally {
      setSavingEditor(false);
    }
  };

  const handleUpload = async () => {
    try {
      const localPath = await pickLocalFile();
      if (!localPath) return;
      const baseName = localPath.split("/").pop() || "upload.bin";
      const remotePath = joinRemote(cwd, baseName);
      await sftpUpload(sessionId, localPath, remotePath);
      onNotify(`已上传 ${baseName}`);
      await loadDir(cwd);
    } catch (err) {
      onNotify(String(err), true);
    }
  };

  const handleDownload = async (entry: SftpEntry) => {
    try {
      const savePath = await pickLocalSavePath(entry.name);
      if (!savePath) return;
      await sftpDownload(sessionId, entry.path, savePath);
      onNotify(`已下载 ${entry.name}`);
    } catch (err) {
      onNotify(String(err), true);
    }
  };

  const handleCreateFolder = async () => {
    const clean = newFolderName.trim();
    if (!clean) return;
    try {
      await sftpMkdir(sessionId, joinRemote(cwd, clean));
      setNewFolderName("");
      setNewFolderOpen(false);
      await loadDir(cwd);
    } catch (err) {
      onNotify(String(err), true);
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
      onNotify(String(err), true);
    }
  };

  const handleDelete = async (entry: SftpEntry) => {
    try {
      await sftpDelete(sessionId, entry.path, entry.is_dir);
      onNotify(`已删除 ${entry.name}`);
      await loadDir(cwd);
    } catch (err) {
      onNotify(String(err), true);
    }
  };

  const pct =
    progress && progress.total_bytes > 0
      ? Math.min(100, Math.round((progress.transferred_bytes / progress.total_bytes) * 100))
      : 0;

  return (
    <aside className="tool-drawer" data-testid="sftp-drawer">
      <div className="drawer-header">
        <span className="drawer-title">
          SFTP · {visibleEntries.length}
        </span>
        <div style={{ display: "flex", gap: 4 }}>
          <button
            className="btn btn-ghost btn-icon btn-sm"
            title="上一级目录"
            onClick={() => void loadDir(parentRemote(cwd))}
          >
            <ArrowUp size={14} />
          </button>
          <button
            className="btn btn-ghost btn-icon btn-sm"
            title="新建目录"
            onClick={() => setNewFolderOpen((v) => !v)}
          >
            <FolderPlus size={14} />
          </button>
          <button
            className="btn btn-ghost btn-icon btn-sm"
            title="上传文件"
            onClick={() => void handleUpload()}
          >
            <Upload size={14} />
          </button>
          <button
            className="btn btn-ghost btn-icon btn-sm"
            title={showHidden ? "隐藏点文件" : "显示隐藏文件"}
            onClick={() => setShowHidden((v) => !v)}
          >
            {showHidden ? <Eye size={14} /> : <EyeOff size={14} />}
          </button>
          <button
            className="btn btn-ghost btn-icon btn-sm"
            title="刷新"
            onClick={() => void loadDir(cwd)}
          >
            <RefreshCw size={14} />
          </button>
          <button className="btn btn-ghost btn-icon btn-sm" title="关闭" onClick={onClose}>
            <X size={14} />
          </button>
        </div>
      </div>

      <div className="breadcrumb-bar mono">
        {crumbs.map((c, idx) => (
          <span key={c.path} style={{ display: "inline-flex", alignItems: "center", gap: 2 }}>
            {idx > 1 && <span style={{ color: "var(--text-muted)" }}>/</span>}
            <button className="crumb-btn" onClick={() => void loadDir(c.path)}>
              {c.label}
            </button>
          </span>
        ))}
      </div>

      <div style={{ padding: "8px 12px 4px", display: "flex", flexDirection: "column", gap: 6 }}>
        <input
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="筛选当前目录"
          style={{
            width: "100%",
            height: 28,
            padding: "0 9px",
            borderRadius: 7,
            border: "1px solid var(--border)",
            background: "var(--bg-canvas)",
            outline: "none",
            fontSize: 12,
          }}
        />
        {newFolderOpen && (
          <div style={{ display: "flex", gap: 6 }}>
            <input
              autoFocus
              value={newFolderName}
              onChange={(e) => setNewFolderName(e.target.value)}
              placeholder="目录名称"
              onKeyDown={(e) => {
                if (e.key === "Enter") void handleCreateFolder();
                if (e.key === "Escape") setNewFolderOpen(false);
              }}
              style={{
                flex: 1,
                height: 28,
                padding: "0 8px",
                borderRadius: 7,
                border: "1px solid var(--accent)",
                background: "var(--bg-canvas)",
                outline: "none",
                fontSize: 12,
              }}
            />
            <button className="btn btn-primary btn-sm" onClick={() => void handleCreateFolder()}>
              创建
            </button>
          </div>
        )}
        {renaming && (
          <div style={{ display: "flex", gap: 6 }}>
            <input
              autoFocus
              value={renameTarget}
              onChange={(e) => setRenameTarget(e.target.value)}
              placeholder="新名称"
              onKeyDown={(e) => {
                if (e.key === "Enter") void handleRenameSubmit();
                if (e.key === "Escape") setRenaming(null);
              }}
              style={{
                flex: 1,
                height: 28,
                padding: "0 8px",
                borderRadius: 7,
                border: "1px solid var(--accent)",
                background: "var(--bg-canvas)",
                outline: "none",
                fontSize: 12,
              }}
            />
            <button className="btn btn-primary btn-sm" onClick={() => void handleRenameSubmit()}>
              确定
            </button>
          </div>
        )}
      </div>

      <div className="drawer-scroll">
        {loading && entries.length === 0 ? (
          <div style={{ padding: 20, textAlign: "center", color: "var(--text-muted)" }}>
            加载中…
          </div>
        ) : visibleEntries.length === 0 ? (
          <div style={{ padding: 20, textAlign: "center", color: "var(--text-muted)" }}>
            目录为空
          </div>
        ) : (
          <div className="sftp-list">
            {visibleEntries.map((entry) => (
              <div
                key={entry.path}
                className="sftp-row"
                data-testid={`sftp-row-${entry.name}`}
                onClick={() => void handleOpenEntry(entry)}
              >
                {entry.is_dir ? (
                  <Folder size={15} style={{ color: "var(--accent)", flexShrink: 0 }} />
                ) : (
                  <FileCode2 size={15} style={{ color: "var(--text-secondary)", flexShrink: 0 }} />
                )}
                <span className="sftp-name">{entry.name}</span>
                <span className="sftp-meta mono">
                  {entry.is_dir ? entry.mode_octal : formatSize(entry.size)}
                </span>
                <div className="sftp-row-actions" onClick={(e) => e.stopPropagation()}>
                  {!entry.is_dir && (
                    <button
                      className="btn btn-ghost btn-icon btn-sm"
                      title="下载"
                      onClick={() => void handleDownload(entry)}
                    >
                      <Download size={13} />
                    </button>
                  )}
                  <button
                    className="btn btn-ghost btn-icon btn-sm"
                    title="重命名"
                    onClick={() => {
                      setRenaming(entry);
                      setRenameTarget(entry.name);
                    }}
                  >
                    <Pencil size={13} />
                  </button>
                  <button
                    className="btn btn-ghost btn-icon btn-sm"
                    title="删除"
                    onClick={() => void handleDelete(entry)}
                  >
                    <Trash2 size={13} />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {progress && !progress.done && (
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
      )}

      {editorFile && (
        <div className="modal-backdrop" onClick={() => setEditorFile(null)}>
          <div
            className="modal-card wide"
            data-testid="remote-editor-modal"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <span className="mono">{editorFile.path}</span>
              <div style={{ display: "flex", gap: 6 }}>
                <button
                  className="btn btn-primary btn-sm"
                  disabled={savingEditor}
                  onClick={() => void handleSaveEditor()}
                >
                  <Save size={13} />
                  {savingEditor ? "保存中" : "保存"}
                </button>
                <button
                  className="btn btn-ghost btn-icon btn-sm"
                  onClick={() => setEditorFile(null)}
                >
                  <X size={15} />
                </button>
              </div>
            </div>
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
          </div>
        </div>
      )}
    </aside>
  );
}
