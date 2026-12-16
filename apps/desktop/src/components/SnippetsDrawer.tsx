import { CornerDownLeft, Play, Plus, Search, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { deleteSnippet, upsertSnippet } from "../api";
import { parseIpcError, type CommandSnippet } from "../types";
import { Button, DrawerShell, Field, TextInput } from "./ui";

interface SnippetsDrawerProps {
  snippets: CommandSnippet[];
  width?: number;
  onRunSnippet: (command: string, execute: boolean) => void;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
  onClose: () => void;
}

export function SnippetsDrawer({
  snippets,
  width,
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
      onNotify(parseIpcError(err).message, true);
    }
  };

  return (
    <DrawerShell
      title="命令片段"
      testId="snippets-drawer"
      width={width}
      onClose={onClose}
      actions={
        <Button variant="secondary" size="sm" onClick={() => setCreating((v) => !v)}>
          <Plus size={12} />
          新建
        </Button>
      }
      subHeader={
        <div className="drawer-subheader">
          <TextInput
            leadingIcon={<Search size={13} />}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜索"
          />
          <div className="pill-group">
            {groups.map((g) => (
              <button
                key={g}
                type="button"
                className={`pill${group === g ? " active" : ""}`}
                onClick={() => setGroup(g)}
              >
                {g}
              </button>
            ))}
          </div>
        </div>
      }
    >
      {creating && (
        <div className="item-card" style={{ marginBottom: 12 }}>
          <div className="form-grid">
            <Field label="名称">
              <TextInput value={name} onChange={(e) => setName(e.target.value)} />
            </Field>
            <Field label="分组">
              <TextInput value={newGroup} onChange={(e) => setNewGroup(e.target.value)} />
            </Field>
            <Field label="命令" full>
              <textarea
                rows={2}
                className="ui-textarea mono"
                value={command}
                onChange={(e) => setCommand(e.target.value)}
              />
            </Field>
          </div>
          <div style={{ display: "flex", justifyContent: "flex-end", gap: 6 }}>
            <Button variant="secondary" size="sm" onClick={() => setCreating(false)}>
              取消
            </Button>
            <Button variant="primary" size="sm" onClick={() => void handleSave()}>
              保存
            </Button>
          </div>
        </div>
      )}

      <div className="snippet-list">
        {filtered.map((snip) => (
          <div key={snip.id} className="snippet-item">
            <div className="snippet-item-head">
              <span className="snippet-item-title">{snip.name}</span>
              <div className="snippet-item-actions">
                <Button
                  variant="ghost"
                  size="icon"
                  className="snippet-delete-btn"
                  title="删除"
                  onClick={() =>
                    void deleteSnippet(snip.id)
                      .then(onRefresh)
                      .catch((err) => onNotify(parseIpcError(err).message, true))
                  }
                >
                  <Trash2 size={12} />
                </Button>
                <Button
                  variant="ghost"
                  size="icon"
                  title="填入"
                  onClick={() => onRunSnippet(snip.command, false)}
                >
                  <CornerDownLeft size={12} />
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  className="snippet-run-btn"
                  onClick={() => onRunSnippet(snip.command, true)}
                >
                  <Play size={11} />
                  执行
                </Button>
              </div>
            </div>
            <div className="snippet-cmd mono" title={snip.command}>
              {snip.command}
            </div>
          </div>
        ))}
      </div>
    </DrawerShell>
  );
}
