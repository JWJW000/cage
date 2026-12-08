import { useMemo, useState } from "react";
import { AlertTriangle, FileCode, RotateCcw, ShieldAlert, Zap } from "lucide-react";
import type { WorktreeDiffFile, WorktreeDiffReport } from "../types";

interface Props {
  diff: WorktreeDiffReport | null;
  loading: boolean;
  collidingFiles: string[];
  onCompareCollision?: (relPath: string) => void;
  onDiscardFile?: (relPath: string) => void;
}

export function PatchCodeBlock({ patch, emptyText = "无文本差异" }: { patch: string; emptyText?: string }) {
  const lines = useMemo(() => (patch ? patch.split("\n") : []), [patch]);
  if (lines.length === 0) {
    return <div className="diff-empty">{emptyText}</div>;
  }
  return (
    <pre className="diff-code mono">
      {lines.map((line, idx) => {
        let cls = "diff-line";
        if (line.startsWith("@@")) cls += " hunk";
        else if (line.startsWith("+") && !line.startsWith("+++")) cls += " add";
        else if (line.startsWith("-") && !line.startsWith("---")) cls += " del";
        else if (line.startsWith("+++") || line.startsWith("---") || line.startsWith("diff --git")) {
          cls += " meta";
        }
        return (
          <div key={idx} className={cls}>
            <span className="diff-ln">{idx + 1}</span>
            <span className="diff-text">{line || " "}</span>
          </div>
        );
      })}
    </pre>
  );
}

export function DiffViewer({
  diff,
  loading,
  collidingFiles,
  onCompareCollision,
  onDiscardFile,
}: Props) {
  const [selectedPath, setSelectedPath] = useState<string | null>(null);
  const collidingSet = useMemo(() => new Set(collidingFiles), [collidingFiles]);

  const files = diff?.files ?? [];
  const activeFile: WorktreeDiffFile | null = useMemo(() => {
    if (files.length === 0) return null;
    return files.find((f) => f.path === selectedPath) ?? files[0];
  }, [files, selectedPath]);

  if (loading && !diff) {
    return <div className="wb-empty">正在读取变更…</div>;
  }

  if (!diff || files.length === 0) {
    return (
      <div className="wb-empty">
        <FileCode size={22} className="muted" />
        <div className="wb-empty-title">当前工作区干净</div>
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
          </div>
          <div className="diff-file-scroll">
            {files.map((f) => {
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
                  <PatchCodeBlock patch={activeFile.patch} />
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
