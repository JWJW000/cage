import {
  ClipboardPaste,
  KeyRound,
  Lock,
  Upload,
  X,
} from "lucide-react";
import { useMemo, useRef, useState } from "react";
import {
  importSshKeyContent,
  importSshKeyFile,
  isTauriRuntime,
  pickPrivateKeyFile,
} from "../../api";
import { parseIpcError, type LocalSshKeyInfo } from "../../types";
import { Badge, Button, TextInput } from "../ui";

export function basenameOf(path: string): string {
  const parts = path.replace(/\\/g, "/").split("/").filter(Boolean);
  return parts[parts.length - 1] ?? path;
}

export function KeyPickerField({
  value,
  onChange,
  localKeys,
  defaultKeyName,
  allowAutoLabel,
  onKeysChanged,
}: {
  value: string;
  onChange: (nextPath: string) => void;
  localKeys: LocalSshKeyInfo[];
  defaultKeyName: string;
  allowAutoLabel: boolean;
  onKeysChanged: () => Promise<void>;
}) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [pasteOpen, setPasteOpen] = useState(false);
  const [pasteName, setPasteName] = useState("");
  const [pasteContent, setPasteContent] = useState("");
  const [importing, setImporting] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const managedKeys = useMemo(() => localKeys.filter((k) => k.managed), [localKeys]);
  const sshDirKeys = useMemo(() => localKeys.filter((k) => !k.managed), [localKeys]);
  const selectedKey = useMemo(
    () => localKeys.find((k) => k.path === value) ?? null,
    [localKeys, value],
  );
  const isCustomPath = Boolean(value && !selectedKey);

  const handleUploadClick = async () => {
    setErrorMsg(null);
    if (isTauriRuntime()) {
      setImporting(true);
      try {
        const picked = await pickPrivateKeyFile();
        if (!picked) return;
        const imported = await importSshKeyFile(picked);
        await onKeysChanged();
        onChange(imported.path);
        setPasteOpen(false);
      } catch (err) {
        setErrorMsg(parseIpcError(err).message);
      } finally {
        setImporting(false);
      }
      return;
    }
    fileInputRef.current?.click();
  };

  const handleBrowserFile = async (file: File | null | undefined) => {
    if (!file) return;
    setErrorMsg(null);
    setImporting(true);
    try {
      const text = await file.text();
      const imported = await importSshKeyContent(file.name, text);
      await onKeysChanged();
      onChange(imported.path);
      setPasteOpen(false);
    } catch (err) {
      setErrorMsg(parseIpcError(err).message);
    } finally {
      setImporting(false);
      if (fileInputRef.current) fileInputRef.current.value = "";
    }
  };

  const handleImportPaste = async () => {
    if (!pasteContent.trim()) return;
    setErrorMsg(null);
    setImporting(true);
    try {
      const suggested = pasteName.trim() || (defaultKeyName ? `${defaultKeyName}.pem` : "imported.pem");
      const imported = await importSshKeyContent(suggested, pasteContent);
      await onKeysChanged();
      onChange(imported.path);
      setPasteContent("");
      setPasteName("");
      setPasteOpen(false);
    } catch (err) {
      setErrorMsg(parseIpcError(err).message);
    } finally {
      setImporting(false);
    }
  };

  return (
    <div
      className={`key-picker${dragOver ? " is-dragover" : ""}`}
      data-testid="host-key-picker"
      onDragOver={(e) => {
        e.preventDefault();
        setDragOver(true);
      }}
      onDragLeave={() => setDragOver(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDragOver(false);
        const f = e.dataTransfer.files?.[0];
        void handleBrowserFile(f);
      }}
    >
      <div className="key-picker-row">
        <select
          className="ui-select key-picker-select"
          data-testid="host-key-select"
          value={value}
          onChange={(e) => {
            setErrorMsg(null);
            onChange(e.target.value);
          }}
        >
          <option value="">{allowAutoLabel ? "自动匹配" : "未选择"}</option>
          {managedKeys.length > 0 && (
            <optgroup label="已导入">
              {managedKeys.map((k) => (
                <option key={k.path} value={k.path}>
                  {k.name} · {k.key_type}
                </option>
              ))}
            </optgroup>
          )}
          {sshDirKeys.length > 0 && (
            <optgroup label="~/.ssh">
              {sshDirKeys.map((k) => (
                <option key={k.path} value={k.path}>
                  {k.name} · {k.key_type}
                </option>
              ))}
            </optgroup>
          )}
          {isCustomPath && <option value={value}>{basenameOf(value)}</option>}
        </select>

        <Button
          variant="secondary"
          size="sm"
          disabled={importing}
          data-testid="host-key-upload-btn"
          title="选择或拖拽私钥文件"
          onClick={() => void handleUploadClick()}
        >
          <Upload size={12} />
          {importing ? "导入中" : "上传"}
        </Button>

        <Button
          variant="ghost"
          size="sm"
          active={pasteOpen}
          data-testid="host-key-paste-btn"
          onClick={() => {
            setErrorMsg(null);
            setPasteOpen((v) => !v);
          }}
        >
          <ClipboardPaste size={12} />
          粘贴
        </Button>

        <input
          ref={fileInputRef}
          type="file"
          data-testid="host-key-file-input"
          style={{ display: "none" }}
          onChange={(e) => void handleBrowserFile(e.target.files?.[0])}
        />
      </div>

      {value && (
        <div className="key-selected-chip" data-testid="host-key-chip" title={value}>
          <span className="key-selected-meta">
            <KeyRound size={12} style={{ color: "var(--accent)" }} />
            <span className="key-selected-name mono">
              {selectedKey ? selectedKey.name : basenameOf(value)}
            </span>
            {selectedKey && <Badge mono>{selectedKey.key_type}</Badge>}
            {(selectedKey?.encrypted || selectedKey?.has_passphrase_hint) && (
              <span title="已加密私钥" style={{ display: "inline-flex", color: "var(--text-muted)" }}>
                <Lock size={11} />
              </span>
            )}
          </span>
          <Button
            variant="ghost"
            size="icon"
            title="清除"
            style={{ width: 20, height: 20 }}
            onClick={() => onChange("")}
          >
            <X size={11} />
          </Button>
        </div>
      )}

      {pasteOpen && (
        <div className="key-paste-panel" data-testid="host-key-paste-panel">
          <TextInput
            mono
            data-testid="host-key-paste-name"
            value={pasteName}
            onChange={(e) => setPasteName(e.target.value)}
            placeholder={defaultKeyName ? `${defaultKeyName}.pem` : "prod.pem"}
          />
          <textarea
            rows={4}
            className="ui-textarea mono"
            data-testid="host-key-paste-content"
            value={pasteContent}
            onChange={(e) => setPasteContent(e.target.value)}
            placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
          />
          <div className="key-paste-actions">
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                setPasteOpen(false);
                setErrorMsg(null);
              }}
            >
              取消
            </Button>
            <Button
              variant="primary"
              size="sm"
              disabled={!pasteContent.trim() || importing}
              data-testid="host-key-paste-submit"
              onClick={() => void handleImportPaste()}
            >
              导入
            </Button>
          </div>
        </div>
      )}

      {errorMsg && (
        <div className="key-error-msg" data-testid="host-key-error">
          {errorMsg}
        </div>
      )}
    </div>
  );
}
