import { CornerDownLeft, Play, Plus, Trash2, X } from "lucide-react";
import { useMemo, useState } from "react";
import { deleteSnippet, upsertSnippet } from "../api";
import type { CommandSnippet } from "../types";

interface SnippetsDrawerProps {
  snippets: CommandSnippet[];
  onRunSnippet: (command: string, execute: boolean) => void;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
  onClose: () => void;
}

export function SnippetsDrawer({
  snippets,
  onRunSnippet,
  onRefresh,
  onNotify,
  onClose,
}: SnippetsDrawerProps) {
  const [query, setQuery] = useState("");
  const [group, setGroup] = useState("全部");
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState("");
  const [newGroup, setNewGroup] = useState("运维");
  const [command, setCommand] = useState("");

  const groups = useMemo(() => {
    const set = new Set<string>(["全部"]);
    for (const s of snippets) set.add(s.group || "运维");
    return Array.from(set);
  }, [snippets]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return snippets.filter((s) => {
      if (group !== "全部" && s.group !== group) return false;
      if (q && !s.name.toLowerCase().includes(q) && !s.command.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [snippets, group, query]);

  const handleSave = async () => {
    if (!name.trim() || !command.trim()) return;
    try {
      await upsertSnippet({
        id: `snip-${Date.now()}`,
        name: name.trim(),
        group: newGroup.trim() || "运维",
        command: command.trim(),
        auto_enter: true,
      });
      setCreating(false);
      setName("");
      setCommand("");
      await onRefresh();
    } catch (err) {
      onNotify(String(err), true);
    }
  };

  return (
    <aside className="tool-drawer" data-testid="snippets-drawer">
      <div className="drawer-header">
        <span className="drawer-title">命令片段 · {filtered.length}</span>
        <div style={{ display: "flex", gap: 4 }}>
          <button className="btn btn-primary btn-sm" onClick={() => setCreating((v) => !v)}>
            <Plus size={13} />
            新建片段
          </button>
          <button className="btn btn-ghost btn-icon btn-sm" title="关闭" onClick={onClose}>
            <X size={14} />
          </button>
        </div>
      </div>

      <div style={{ padding: "8px 12px 6px", display: "flex", flexDirection: "column", gap: 8 }}>
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="搜索片段或命令"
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
        <div className="pill-group">
          {groups.map((g) => (
            <button
              key={g}
              className={`pill${group === g ? " active" : ""}`}
              style={{ height: 24, fontSize: 11.5 }}
              onClick={() => setGroup(g)}
            >
              {g}
            </button>
          ))}
        </div>
      </div>

      <div className="drawer-scroll">
        {creating && (
          <div className="item-card" style={{ marginBottom: 12 }}>
            <div className="form-grid">
              <div className="field">
                <label>名称</label>
                <input value={name} onChange={(e) => setName(e.target.value)} placeholder="查看日志" />
              </div>
              <div className="field">
                <label>分组</label>
                <input value={newGroup} onChange={(e) => setNewGroup(e.target.value)} />
              </div>
              <div className="field full">
                <label>命令</label>
                <textarea
                  rows={2}
                  className="mono"
                  value={command}
                  onChange={(e) => setCommand(e.target.value)}
                  placeholder="journalctl -u nginx -f"
                />
              </div>
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 6 }}>
              <button className="btn btn-sm" onClick={() => setCreating(false)}>
                取消
              </button>
              <button className="btn btn-primary btn-sm" onClick={() => void handleSave()}>
                保存
              </button>
            </div>
          </div>
        )}

        {filtered.map((snip) => (
          <div key={snip.id} className="item-card">
            <div className="item-card-row">
              <div style={{ display: "flex", alignItems: "center", gap: 7, minWidth: 0 }}>
                <span style={{ fontWeight: 600 }}>{snip.name}</span>
                <span className="badge">{snip.group}</span>
              </div>
              <div style={{ display: "flex", gap: 4 }}>
                <button
                  className="btn btn-ghost btn-sm"
                  title="仅填入终端"
                  onClick={() => onRunSnippet(snip.command, false)}
                >
                  <CornerDownLeft size={12} />
                  填入
                </button>
                <button
                  className="btn btn-primary btn-sm"
                  title="发送到终端并执行"
                  onClick={() => onRunSnippet(snip.command, true)}
                >
                  <Play size={12} />
                  执行
                </button>
                <button
                  className="btn btn-ghost btn-icon btn-sm"
                  title="删除"
                  onClick={() => void deleteSnippet(snip.id).then(onRefresh)}
                >
                  <Trash2 size={12} />
                </button>
              </div>
            </div>
            <div className="snippet-cmd mono">{snip.command}</div>
          </div>
        ))}
      </div>
    </aside>
  );
}
