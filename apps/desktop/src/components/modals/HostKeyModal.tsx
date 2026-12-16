import { ShieldAlert, ShieldCheck } from "lucide-react";
import type { StructuredIpcError } from "../../types";
import { Button, Dialog, Field } from "../ui";

export function HostKeyModal({
  error,
  onTrustAndSave,
  onAcceptOnce,
  onCancel,
}: {
  error: StructuredIpcError;
  onTrustAndSave: () => void;
  onAcceptOnce: () => void;
  onCancel: () => void;
}) {
  const isMismatch = error.code === "HOST_KEY_MISMATCH";
  const isTlsCert = error.key_type === "TLS-X509";

  return (
    <Dialog
      onClose={onCancel}
      icon={
        isMismatch ? (
          <ShieldAlert size={16} style={{ color: "var(--red)" }} />
        ) : (
          <ShieldCheck size={16} style={{ color: "var(--amber)" }} />
        )
      }
      title={
        isMismatch
          ? isTlsCert
            ? "证书指纹不匹配"
            : "主机密钥不匹配"
          : isTlsCert
            ? "确认远程证书"
            : "确认主机指纹"
      }
      testId="host-key-modal"
      footer={
        <>
          <Button variant="secondary" onClick={onCancel}>
            {isMismatch ? "关闭" : "取消"}
          </Button>
          {!isMismatch && (
            <>
              <Button variant="secondary" onClick={onAcceptOnce}>
                仅本次
              </Button>
              <Button variant="primary" onClick={onTrustAndSave}>
                信任并连接
              </Button>
            </>
          )}
        </>
      }
    >
      {isMismatch ? (
        <>
          <div className="danger-banner">远端指纹与本地记录不一致，已阻止连接</div>
          <div className="mono" style={{ fontSize: 13, color: "var(--text-secondary)" }}>
            {error.host}:{error.port} · {error.key_type}
          </div>
          <Field label="本地指纹">
            <div className="fingerprint-box mono">{error.expected_fingerprint}</div>
          </Field>
          <Field label="远端指纹">
            <div className="fingerprint-box mono">{error.actual_fingerprint}</div>
          </Field>
        </>
      ) : (
        <>
          <div className="mono" style={{ fontSize: 13, color: "var(--text-secondary)" }}>
            {error.host}:{error.port} · {error.key_type}
          </div>
          <Field label="SHA-256">
            <div className="fingerprint-box mono">{error.fingerprint}</div>
          </Field>
        </>
      )}
    </Dialog>
  );
}
