import { useEffect, useState } from "react";
import type { IncomingApprovalEvent } from "../../types";
import { Button, Dialog, Switch } from "../ui";

export function PeerApprovalModal({
  request,
  onRespond,
}: {
  request: IncomingApprovalEvent | null;
  onRespond: (requestId: string, allow: boolean, remember: boolean) => Promise<void>;
}) {
  const [remember, setRemember] = useState(true);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (request) setRemember(true);
  }, [request]);

  if (!request) return null;

  const submit = async (allow: boolean) => {
    setSubmitting(true);
    try {
      await onRespond(request.request_id, allow, allow && remember);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog
      open
      onClose={() => void submit(false)}
      title="远程控制请求"
      size="sm"
      testId="peer-approval-modal"
      footer={
        <>
          <Button variant="secondary" disabled={submitting} onClick={() => void submit(false)}>
            拒绝
          </Button>
          <Button
            variant="primary"
            disabled={submitting}
            data-testid="peer-approval-allow-btn"
            onClick={() => void submit(true)}
          >
            允许
          </Button>
        </>
      }
    >
      <div className="peer-approval-body">
        <div className="peer-approval-peer">{request.controller_name}</div>
        <div className="peer-approval-meta mono">
          {request.formatted_device_id} · {request.transport}
        </div>
        <div className="peer-sas-box mono">{request.verification_code}</div>
        <div className="peer-switch-row" style={{ marginTop: 12 }}>
          <span>记住此设备</span>
          <Switch checked={remember} onChange={setRemember} ariaLabel="记住此设备" />
        </div>
      </div>
    </Dialog>
  );
}
