import { KeyRound } from "lucide-react";
import { useState } from "react";
import type { LocalSshKeyInfo } from "../../types";
import {
  Button,
  Dialog,
  Field,
  PasswordInput,
  SegmentedControl,
  Switch,
  TextInput,
} from "../ui";
import { KeyPickerField } from "./KeyPickerField";

export function AuthPromptModal({
  targetLabel,
  initialUsername,
  initialMethod,
  initialIdentityFile,
  localKeys,
  canSaveKeychain,
  passwordOnly = false,
  allowEmptyUsername = false,
  errorMessage,
  onKeysChanged,
  onSubmit,
  onCancel,
}: {
  targetLabel: string;
  initialUsername: string;
  initialMethod: "password" | "key";
  initialIdentityFile: string;
  localKeys: LocalSshKeyInfo[];
  canSaveKeychain: boolean;
  passwordOnly?: boolean;
  allowEmptyUsername?: boolean;
  errorMessage?: string | null;
  onKeysChanged: () => Promise<void>;
  onSubmit: (payload: {
    username: string;
    method: "password" | "key";
    password: string;
    identityFile: string;
    passphrase: string;
    saveToKeychain: boolean;
  }) => void;
  onCancel: () => void;
}) {
  const [method, setMethod] = useState<"password" | "key">(passwordOnly ? "password" : initialMethod);
  const [username, setUsername] = useState(initialUsername);
  const [password, setPassword] = useState("");
  const [identityFile, setIdentityFile] = useState(initialIdentityFile);
  const [passphrase, setPassphrase] = useState("");
  const [saveKeychain, setSaveKeychain] = useState(canSaveKeychain);

  const effectiveMethod = passwordOnly ? "password" : method;
  const canConnect =
    (allowEmptyUsername || Boolean(username.trim())) &&
    (effectiveMethod === "password" ? Boolean(password) : Boolean(identityFile.trim()));

  const submit = () => {
    if (!canConnect) return;
    onSubmit({
      username: username.trim(),
      method: effectiveMethod,
      password,
      identityFile: identityFile.trim(),
      passphrase,
      saveToKeychain: effectiveMethod === "password" && saveKeychain,
    });
  };

  return (
    <Dialog
      size="sm"
      onClose={onCancel}
      icon={<KeyRound size={14} style={{ color: "var(--accent)" }} />}
      title={`用户身份验证 · ${targetLabel}`}
      testId="auth-prompt-modal"
      footer={
        <>
          <Button variant="secondary" onClick={onCancel}>
            取消
          </Button>
          <Button variant="primary" disabled={!canConnect} onClick={submit}>
            连接
          </Button>
        </>
      }
    >
      {errorMessage && errorMessage !== "请输入登录密码" && (
        <div className="desktop-launch-status" data-testid="auth-prompt-status">
          <span>{errorMessage}</span>
        </div>
      )}

      {!passwordOnly && (
        <Field label="方法">
          <SegmentedControl
            fullWidth
            value={method}
            onChange={setMethod}
            options={[
              { value: "password", label: "密码" },
              { value: "key", label: "私钥" },
            ]}
          />
        </Field>
      )}

      <Field label="用户名">
        <TextInput
          mono
          data-testid="auth-prompt-username"
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          placeholder={allowEmptyUsername ? "可选" : ""}
          onKeyDown={(e) => {
            if (e.key === "Enter") submit();
          }}
        />
      </Field>

      {effectiveMethod === "password" ? (
        <>
          <Field label="密码">
            <PasswordInput
              autoFocus
              data-testid="auth-prompt-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") submit();
              }}
            />
          </Field>
          {canSaveKeychain && (
            <div className="switch-row">
              <span>记住密码</span>
              <Switch checked={saveKeychain} onChange={setSaveKeychain} ariaLabel="记住密码" />
            </div>
          )}
        </>
      ) : (
        <>
          <Field label="私钥">
            <KeyPickerField
              value={identityFile}
              onChange={setIdentityFile}
              localKeys={localKeys}
              defaultKeyName={targetLabel}
              allowAutoLabel={false}
              onKeysChanged={onKeysChanged}
            />
          </Field>
          <Field label="私钥口令">
            <PasswordInput
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") submit();
              }}
            />
          </Field>
        </>
      )}
    </Dialog>
  );
}
