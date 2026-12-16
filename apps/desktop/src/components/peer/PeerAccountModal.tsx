import {
  Check,
  Copy,
  ExternalLink,
  Loader2,
  LogOut,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { openExternalUrl, peerGithubDevicePoll, peerGithubDeviceStart } from "../../api";
import { parseIpcError, type GithubDeviceStartResult, type PeerRuntimeStatus } from "../../types";
import {
  Button,
  Dialog,
  Field,
  PasswordInput,
  SegmentedControl,
  TextInput,
} from "../ui";

export function PeerAccountModal({
  open,
  status,
  onLogin,
  onRegister,
  onGithubLoggedIn,
  onLogout,
  onClose,
}: {
  open: boolean;
  status: PeerRuntimeStatus | null;
  onLogin: (relayAddr: string, username: string, password: string) => Promise<void>;
  onRegister: (
    relayAddr: string,
    username: string,
    password: string,
    inviteCode: string,
  ) => Promise<void>;
  onGithubLoggedIn: (nextStatus: PeerRuntimeStatus) => void;
  onLogout: () => Promise<void>;
  onClose: () => void;
}) {
  const [mode, setMode] = useState<"github" | "login" | "register">("github");
  const [relayAddr, setRelayAddr] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [inviteCode, setInviteCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [ghFlow, setGhFlow] = useState<GithubDeviceStartResult | null>(null);
  const [ghCopied, setGhCopied] = useState(false);
  const pollTimerRef = useRef<number | null>(null);
  const pollCancelledRef = useRef(false);
  const wasOpenRef = useRef(false);

  const stopGithubPolling = () => {
    pollCancelledRef.current = true;
    if (pollTimerRef.current !== null) {
      window.clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }
    setGhFlow(null);
  };

  useEffect(() => {
    if (!open) {
      wasOpenRef.current = false;
      stopGithubPolling();
      return;
    }
    if (wasOpenRef.current) return;
    wasOpenRef.current = true;
    setRelayAddr(status?.relay_addr ?? "");
    setUsername("");
    setPassword("");
    setInviteCode("");
    setErrorMsg(null);
    setGhFlow(null);
    setGhCopied(false);
    setMode("github");
  }, [open, status?.relay_addr]);

  useEffect(() => {
    return () => {
      pollCancelledRef.current = true;
      if (pollTimerRef.current !== null) {
        window.clearTimeout(pollTimerRef.current);
      }
    };
  }, []);

  if (!open) return null;

  const loggedInUser = status?.account_username ?? null;

  const scheduleGithubPoll = (addr: string, flowId: string, delaySecs: number) => {
    if (pollCancelledRef.current) return;
    pollTimerRef.current = window.setTimeout(async () => {
      pollTimerRef.current = null;
      if (pollCancelledRef.current) return;
      try {
        const res = await peerGithubDevicePoll(addr, flowId);
        if (pollCancelledRef.current) return;
        if (res.state === "completed") {
          stopGithubPolling();
          onGithubLoggedIn(res.status);
          onClose();
        } else {
          scheduleGithubPoll(addr, flowId, Math.max(1, res.interval));
        }
      } catch (err) {
        if (pollCancelledRef.current) return;
        stopGithubPolling();
        setErrorMsg(parseIpcError(err).message);
      }
    }, Math.max(1, delaySecs) * 1000);
  };

  const startGithubLogin = async () => {
    const addr = relayAddr.trim();
    if (!addr || busy) return;
    stopGithubPolling();
    setBusy(true);
    setErrorMsg(null);
    try {
      const started = await peerGithubDeviceStart(addr, inviteCode.trim());
      setGhFlow(started);
      try {
        await navigator.clipboard.writeText(started.user_code);
        setGhCopied(true);
        window.setTimeout(() => setGhCopied(false), 1800);
      } catch {
        // Ignore clipboard denial in headless tests
      }
      void openExternalUrl(started.verification_uri).catch(() => {});
      pollCancelledRef.current = false;
      scheduleGithubPoll(addr, started.flow_id, started.interval);
    } catch (err) {
      setErrorMsg(parseIpcError(err).message);
    } finally {
      setBusy(false);
    }
  };

  const submit = async () => {
    if (mode === "github") {
      await startGithubLogin();
      return;
    }
    if (!relayAddr.trim() || !username.trim() || !password) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      if (mode === "register") {
        await onRegister(relayAddr.trim(), username.trim(), password, inviteCode.trim());
      } else {
        await onLogin(relayAddr.trim(), username.trim(), password);
      }
      onClose();
    } catch (err) {
      setErrorMsg(parseIpcError(err).message);
    } finally {
      setBusy(false);
    }
  };

  const handleLogout = async () => {
    setBusy(true);
    setErrorMsg(null);
    try {
      await onLogout();
      onClose();
    } catch (err) {
      setErrorMsg(parseIpcError(err).message);
    } finally {
      setBusy(false);
    }
  };

  if (loggedInUser) {
    return (
      <Dialog
        open={open}
        onClose={onClose}
        title="账号"
        size="sm"
        testId="peer-account-modal"
        footer={
          <>
            <Button variant="secondary" onClick={onClose}>
              关闭
            </Button>
            <Button
              variant="danger"
              disabled={busy}
              data-testid="peer-account-logout-btn"
              onClick={() => void handleLogout()}
            >
              <LogOut size={13} />
              {busy ? "退出中" : "退出登录"}
            </Button>
          </>
        }
      >
        <div className="peer-settings-grid">
          <div className="peer-account-card">
            <div>
              <div className="peer-account-user">{loggedInUser}</div>
              <div className="peer-account-meta mono">
                {status?.relay_addr ?? "未配置中继"}
                {status?.host_enabled
                  ? ` · ${status.relay_connected ? "在线" : "连接中"}`
                  : " · 未开启被控"}
              </div>
            </div>
            <span className={`peer-dot${status?.relay_connected ? " is-live" : ""}`} />
          </div>
          {errorMsg && <div className="peer-account-error">{errorMsg}</div>}
        </div>
      </Dialog>
    );
  }

  const canSubmit =
    mode === "github"
      ? Boolean(relayAddr.trim() && !busy && !ghFlow)
      : Boolean(relayAddr.trim() && username.trim() && password.length >= 6 && !busy);

  return (
    <Dialog
      open={open}
      onClose={() => {
        stopGithubPolling();
        onClose();
      }}
      title="账号登录"
      size="sm"
      testId="peer-account-modal"
      footer={
        <>
          <Button
            variant="secondary"
            onClick={() => {
              stopGithubPolling();
              onClose();
            }}
          >
            取消
          </Button>
          {!ghFlow && (
            <Button
              variant="primary"
              disabled={!canSubmit}
              data-testid="peer-account-submit-btn"
              onClick={() => void submit()}
            >
              {busy
                ? "连接中"
                : mode === "github"
                  ? "使用 GitHub 登录"
                  : mode === "register"
                    ? "注册并登录"
                    : "登录"}
            </Button>
          )}
        </>
      }
    >
      <div className="peer-settings-grid">
        <SegmentedControl
          value={mode}
          fullWidth
          testId="peer-account-mode-seg"
          options={[
            { value: "github", label: "GitHub" },
            { value: "login", label: "账号登录" },
            { value: "register", label: "注册" },
          ]}
          onChange={(v) => {
            stopGithubPolling();
            setMode(v);
            setErrorMsg(null);
          }}
        />

        <Field label="中继地址" full>
          <TextInput
            mono
            disabled={Boolean(ghFlow)}
            value={relayAddr}
            onChange={(e) => setRelayAddr(e.target.value)}
            placeholder="host:24433"
            data-testid="peer-account-relay-input"
            onKeyDown={(e) => {
              if (e.key === "Enter" && canSubmit) void submit();
            }}
          />
        </Field>

        {mode === "github" ? (
          ghFlow ? (
            <div className="peer-github-box" data-testid="peer-github-code-box">
              <div className="peer-github-code-row">
                <span className="peer-github-code mono" data-testid="peer-github-user-code">
                  {ghFlow.user_code}
                </span>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => {
                    void navigator.clipboard.writeText(ghFlow.user_code);
                    setGhCopied(true);
                    window.setTimeout(() => setGhCopied(false), 1600);
                  }}
                >
                  {ghCopied ? <Check size={13} /> : <Copy size={13} />}
                  {ghCopied ? "已复制" : "复制"}
                </Button>
              </div>
              <div className="peer-github-status">
                <Loader2 size={13} className="ui-spin" />
                <span>等待 GitHub 授权</span>
                <Button
                  size="sm"
                  variant="secondary"
                  style={{ marginLeft: "auto" }}
                  onClick={() => void openExternalUrl(ghFlow.verification_uri)}
                >
                  <ExternalLink size={12} />
                  打开 GitHub
                </Button>
              </div>
            </div>
          ) : (
            <Field label="邀请码" full>
              <PasswordInput
                value={inviteCode}
                onChange={(e) => setInviteCode(e.target.value)}
                placeholder="白名单账号或已登录过可留空"
                data-testid="peer-account-invite-input"
                onKeyDown={(e) => {
                  if (e.key === "Enter" && canSubmit) void submit();
                }}
              />
            </Field>
          )
        ) : (
          <>
            <Field label="账号" full>
              <TextInput
                autoFocus
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="用户名或邮箱"
                data-testid="peer-account-username-input"
              />
            </Field>

            <Field label="密码" full>
              <PasswordInput
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="至少 6 位"
                data-testid="peer-account-password-input"
                onKeyDown={(e) => {
                  if (e.key === "Enter" && canSubmit) void submit();
                }}
              />
            </Field>

            {mode === "register" && (
              <Field label="邀请码" full>
                <PasswordInput
                  value={inviteCode}
                  onChange={(e) => setInviteCode(e.target.value)}
                  placeholder="中继访问令牌，开放服务器可留空"
                  data-testid="peer-account-invite-input"
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && canSubmit) void submit();
                  }}
                />
              </Field>
            )}
          </>
        )}

        {errorMsg && (
          <div className="peer-account-error" data-testid="peer-account-error">
            {errorMsg}
          </div>
        )}
      </div>
    </Dialog>
  );
}
