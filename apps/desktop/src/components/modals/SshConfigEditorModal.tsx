import { FileCode2, Save } from "lucide-react";
import { useEffect, useState } from "react";
import { readSshConfigRaw, writeSshConfigRaw } from "../../api";
import { parseIpcError } from "../../types";
import { Button, ConfirmDialog, Dialog } from "../ui";

export function SshConfigEditorModal({
  onSaved,
  onNotify,
  onClose,
}: {
  onSaved: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
  onClose: () => void;
}) {
  const [path, setPath] = useState("~/.ssh/config");
  const [content, setContent] = useState("");
  const [savedContent, setSavedContent] = useState("");
  const [confirmDiscard, setConfirmDiscard] = useState(false);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [savedFlag, setSavedFlag] = useState(false);

  useEffect(() => {
    let active = true;
    void readSshConfigRaw()
      .then((doc) => {
        if (!active) return;
        setPath(doc.path);
        setContent(doc.content);
        setSavedContent(doc.content);
      })
      .catch((err) => onNotify(parseIpcError(err).message, true))
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [onNotify]);

  const handleSave = async () => {
    setSaving(true);
    try {
      await writeSshConfigRaw(content);
      setSavedContent(content);
      await onSaved();
      setSavedFlag(true);
      window.setTimeout(() => setSavedFlag(false), 1200);
    } catch (err) {
      onNotify(parseIpcError(err).message, true);
    } finally {
      setSaving(false);
    }
  };

  const requestClose = () => {
    if (!loading && content !== savedContent) {
      setConfirmDiscard(true);
      return;
    }
    onClose();
  };

  return (
    <>
      <Dialog
        size="lg"
        onClose={requestClose}
        icon={<FileCode2 size={15} style={{ color: "var(--accent)" }} />}
        title={<span className="mono">{path}</span>}
        testId="ssh-config-editor-modal"
        headerRight={
          <Button
            variant="primary"
            size="sm"
            disabled={loading || saving}
            onClick={() => void handleSave()}
          >
            <Save size={13} />
            {saving ? "保存中" : savedFlag ? "已保存" : "保存"}
          </Button>
        }
      >
        <textarea
          className="editor-textarea mono"
          value={content}
          disabled={loading}
          onChange={(e) => setContent(e.target.value)}
          onKeyDown={(e) => {
            if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
              e.preventDefault();
              void handleSave();
            }
          }}
        />
      </Dialog>

      <ConfirmDialog
        open={confirmDiscard}
        title="放弃未保存的更改"
        detail={path}
        confirmLabel="放弃"
        danger
        onConfirm={() => {
          setConfirmDiscard(false);
          onClose();
        }}
        onClose={() => setConfirmDiscard(false)}
      />
    </>
  );
}
