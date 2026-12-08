import { useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  FileCode,
  RotateCcw,
  Search,
  ShieldAlert,
  WrapText,
  Zap,
} from "lucide-react";
import type { WorktreeDiffFile, WorktreeDiffReport } from "../types";

interface Props {
  diff: WorktreeDiffReport | null;
  loading: boolean;
  collidingFiles: string[];
  onCompareCollision?: (relPath: string) => void;
  onDiscardFile?: (relPath: string) => void;
  onDiscardAll?: () => void;
}

interface ParsedDiffLine {
  kind: "hunk" | "add" | "del" | "meta" | "ctx";
  oldNum: number | null;
  newNum: number | null;
  text: string;
}

const HUNK_RE = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/;

function parseUnifiedPatch(patch: string): ParsedDiffLine[] {
  if (!patch) return [];
  const rawLines = patch.split("\n");
  const out: ParsedDiffLine[] = [];
  let oldLn = 0;
  let newLn = 0;
  let inHunk = false;

  for (const line of rawLines) {
    const hunkMatch = HUNK_RE.exec(line);
    if (hunkMatch) {
      oldLn = Number.parseInt(hunkMatch[1], 10);
      newLn = Number.parseInt(hunkMatch[2], 10);
      inHunk = true;
      out.push({ kind: "hunk", oldNum: null, newNum: null, text: line });
      continue;
    }
    if (
      !inHunk ||
      line.startsWith("+++") ||
      line.startsWith("---") ||
      line.startsWith("diff --git") ||
      line.startsWith("index ")
    ) {
      out.push({ kind: "meta", oldNum: null, newNum: null, text: line });
      continue;
    }
    if (line.startsWith("+")) {
      out.push({ kind: "add", oldNum: null, newNum: newLn, text: line });
      newLn += 1;
    } else if (line.startsWith("-")) {
      out.push({ kind: "del", oldNum: oldLn, newNum: null, text: line });
      oldLn += 1;
    } else if (line.startsWith("\\ No newline")) {
      out.push({ kind: "meta", oldNum: null, newNum: null, text: line });
    } else {
      out.push({ kind: "ctx", oldNum: oldLn, newNum: newLn, text: line });
      oldLn += 1;
      newLn += 1;
    }
  }
  return out;
}

export function PatchCodeBlock({
  patch,
  emptyText = "无文本差异",
  wrap = false,
}: {
  patch: string;
  emptyText?: string;
  wrap?: boolean;
}) {
  const parsed = useMemo(() => parseUnifiedPatch(patch), [patch]);
  if (parsed.length === 0) {
    return <div className="diff-empty">{emptyText}</div>;
  }
  return (
    <pre className={`diff-code mono ${wrap ? "wrap" : ""}`}>
      {parsed.map((line, idx) => (
        <div key={idx} className={`diff-line ${line.kind === "ctx" ? "" : line.kind}`}>
          <span className="diff-ln">{line.oldNum ?? ""}</span>
          <span className="diff-ln">{line.newNum ?? ""}</span>
          <span className="diff-text">{line.text || " "}</span>
        </div>
      ))}
    </pre>
  );
}

export function DiffViewer({
  diff,
  loading,
  collidingFiles,
  onCompareCollision,
  onDiscardFile,
  onDiscardAll,
}: Props) {
  const [selectedPath, setSelectedPath] = useState<string | null>(null);
  const [fileQuery, setFileQuery] = useState("");
  const [wrap, setWrap] = useState(false);
  const [copiedPath, setCopiedPath] = useState(false);
  const collidingSet = useMemo(() => new Set(collidingFiles), [collidingFiles]);

  const files = diff?.files ?? [];
  const filteredFiles = useMemo(() => {
    const q = fileQuery.trim().toLowerCase();
    if (!q) return files;
    return files.filter((f) => f.path.toLowerCase().includes(q));
  }, [files, fileQuery]);

  const activeFile: WorktreeDiffFile | null = useMemo(() => {
    if (filteredFiles.length === 0) return null;
    return filteredFiles.find((f) => f.path === selectedPath) ?? filteredFiles[0];
  }, [filteredFiles, selectedPath]);

  const handleCopyPath = async (p: string) => {
    try {
      await navigator.clipboard?.writeText(p);
      setCopiedPath(true);
      window.setTimeout(() => setCopiedPath(false), 1400);
    } catch {
      // ignore clipboard restrictions
    }
  };

  if (loading && !diff) {
    return <div className="wb-empty">正在读取变更…</div>;
  }

  if (!diff || files.length === 0) {
    return (
      <div className="wb-empty">
        <FileCode size={22} className="muted" />
        <div className="wb-empty-title">当前范围无改动</div>
      </div>
    );
  }

  const secretFindings = diff.secret_scan?.findings ?? [];

  return (
    <div className="diff-viewer">
      {secretFindings.length > 0 && (
        <div className="inline-banner coral">
          <ShieldAlert size={15} />
          <div className="inline-banner-text">
            检测到 {secretFindings.length} 处敏感凭据 ·{" "}
            {secretFindings
              .slice(0, 2)
              .map((f) => `${f.file}:${f.line}`)
              .join(" · ")}
          </div>
        </div>
      )}

      <div className="diff-split">
        <div className="diff-file-list">
          <div className="diff-file-list-head">
            <span className="mono">
              {diff.total_files} 个文件 ·{" "}
              <span className="text-emerald">+{diff.total_additions}</span>{" "}
              <span className="text-coral">-{diff.total_deletions}</span>
            </span>
            {onDiscardAll && (
              <button
                type="button"
                className="icon-btn sm-btn"
                title="还原全部未提交改动"
                onClick={onDiscardAll}
              >
                <RotateCcw size={12} />
              </button>
            )}
          </div>
          {files.length >= 4 && (
            <div className="diff-filter-box">
              <Search size={12} className="muted" />
              <input
                type="text"
                className="diff-filter-input"
                placeholder="筛选文件…"
                value={fileQuery}
                onChange={(e) => setFileQuery(e.target.value)}
              />
            </div>
          )}
          <div className="diff-file-scroll">
            {filteredFiles.map((f) => {
              const isSelected = activeFile?.path === f.path;
              const isColliding = collidingSet.has(f.path);
              return (
                <button
                  key={f.path}
                  type="button"
                  className={`diff-file-row ${isSelected ? "selected" : ""}`}
                  onClick={() => setSelectedPath(f.path)}
                >
                  <span className={`diff-status-badge status-${f.status.toLowerCase()}`}>
                    {f.status}
                  </span>
                  <span className="diff-file-path mono truncate" title={f.path}>
                    {f.path}
                  </span>
                  {isColliding && (
                    <span className="tag coral" title="与其他并行分支冲突">
                      <Zap size={10} />
                    </span>
                  )}
                  <span className="diff-file-stat mono">
                    {f.additions > 0 && <span className="text-emerald">+{f.additions}</span>}
                    {f.deletions > 0 && <span className="text-coral">-{f.deletions}</span>}
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        <div className="diff-patch-pane">
          {activeFile && (
            <>
              <div className="diff-patch-head">
                <div className="diff-patch-title mono truncate" title={activeFile.path}>
                  {activeFile.path}
                </div>
                <div className="row-inline-actions">
                  <button
                    type="button"
                    className="icon-btn"
                    title="复制文件路径"
                    onClick={() => handleCopyPath(activeFile.path)}
                  >
                    {copiedPath ? <Check size={12} className="text-emerald" /> : <Copy size={12} />}
                  </button>
                  <button
                    type="button"
                    className={`icon-btn ${wrap ? "active-icon" : ""}`}
                    title="切换自动换行"
                    onClick={() => setWrap((w) => !w)}
                  >
                    <WrapText size={13} />
                  </button>
                  {collidingSet.has(activeFile.path) && onCompareCollision && (
                    <button
                      type="button"
                      className="btn sm danger"
                      onClick={() => onCompareCollision(activeFile.path)}
                    >
                      <Zap size={12} />
                      对比冲突
                    </button>
                  )}
                  {onDiscardFile && (
                    <button
                      type="button"
                      className="btn sm ghost"
                      title="还原该文件未提交改动"
                      onClick={() => onDiscardFile(activeFile.path)}
                    >
                      <RotateCcw size={12} />
                      还原
                    </button>
                  )}
                </div>
              </div>
              <div className="diff-patch-body">
                {activeFile.is_binary ? (
                  <div className="diff-empty">
                    <AlertTriangle size={16} />
                    <span>二进制文件</span>
                  </div>
                ) : (
                  <PatchCodeBlock patch={activeFile.patch} wrap={wrap} />
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
