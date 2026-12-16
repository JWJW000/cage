import { useCallback, useEffect, useRef, useState } from "react";
import {
  disconnectIncomingPeers,
  discoverPeers,
  getPeerStatus,
  openMacosPrivacyPane,
  peerAccountLogin,
  peerAccountLogout,
  peerAccountRegister,
  requestLocalStreamPermissions,
  respondPeerApproval,
  revokeTrustedPeer,
  setupLocalStreamSigner,
  subscribePeerEvents,
  updatePeerConfig,
} from "../api";
import {
  parseIpcError,
  type DiscoveredPeer,
  type IncomingApprovalEvent,
  type PeerHostConfigUpdate,
  type PeerRuntimeStatus,
} from "../types";
import type { PeerPasswordPromptState } from "./sessionHelpers";

export function usePeerWorkspace(notify: (msg: string, isError?: boolean) => void) {
  const [peerStatus, setPeerStatus] = useState<PeerRuntimeStatus | null>(null);
  const [discoveredPeers, setDiscoveredPeers] = useState<DiscoveredPeer[]>([]);
  const [discoveringPeers, setDiscoveringPeers] = useState(false);
  const [peerSettingsOpen, setPeerSettingsOpen] = useState(false);
  const [peerAccountOpen, setPeerAccountOpen] = useState(false);
  const [incomingApproval, setIncomingApproval] = useState<IncomingApprovalEvent | null>(null);
  const [peerPasswordPrompt, setPeerPasswordPrompt] = useState<PeerPasswordPromptState | null>(
    null,
  );

  const refreshPeerStatus = useCallback(async (checkPerms = false) => {
    try {
      const st = await getPeerStatus(checkPerms);
      setPeerStatus(st);
    } catch {
      // Ignore transient startup status fetch failures
    }
  }, []);

  const refreshDiscoveredPeers = useCallback(async () => {
    setDiscoveringPeers(true);
    try {
      const list = await discoverPeers();
      setDiscoveredPeers(list);
    } catch {
      // Non-fatal
    } finally {
      setDiscoveringPeers(false);
    }
  }, []);

  useEffect(() => {
    void refreshPeerStatus(true);
    void refreshDiscoveredPeers();
  }, [refreshPeerStatus, refreshDiscoveredPeers]);

  const refreshPeerStatusRef = useRef(refreshPeerStatus);
  refreshPeerStatusRef.current = refreshPeerStatus;

  useEffect(() => {
    let cancelled = false;
    let dispose: (() => void) | undefined;
    void subscribePeerEvents({
      onIncomingApproval: (req) => setIncomingApproval(req),
      onStatusChanged: () => {
        void refreshPeerStatusRef.current(false);
      },
    })
      .then((un) => {
        if (cancelled) un();
        else dispose = un;
      })
      .catch(() => {});
    return () => {
      cancelled = true;
      dispose?.();
    };
  }, []);

  const handleTogglePeerHost = useCallback(
    async (enabled: boolean) => {
      try {
        const st = await updatePeerConfig({ host_enabled: enabled });
        setPeerStatus(st);
        if (enabled) {
          void refreshPeerStatus(true);
        }
      } catch (err) {
        notify(parseIpcError(err).message, true);
      }
    },
    [notify, refreshPeerStatus],
  );

  const handleOpenPeerAccount = useCallback(() => {
    setPeerAccountOpen(true);
    void refreshPeerStatus(false);
  }, [refreshPeerStatus]);

  const handleOpenPeerSettings = useCallback(() => {
    setPeerSettingsOpen(true);
    void refreshPeerStatus(true);
  }, [refreshPeerStatus]);

  const handleDisconnectIncomingPeers = useCallback(async () => {
    try {
      await disconnectIncomingPeers();
      await refreshPeerStatus(false);
    } catch (err) {
      notify(parseIpcError(err).message, true);
    }
  }, [notify, refreshPeerStatus]);

  const handleRequestPeerPermissions = useCallback(async () => {
    try {
      const perms = await requestLocalStreamPermissions();
      setPeerStatus((prev) => (prev ? { ...prev, permissions: perms } : prev));
    } catch (err) {
      notify(parseIpcError(err).message, true);
    }
  }, [notify]);

  const handleSetupLocalSigner = useCallback(async () => {
    try {
      const perms = await setupLocalStreamSigner();
      setPeerStatus((prev) => (prev ? { ...prev, permissions: perms } : prev));
      notify("已启用持久授权");
    } catch (err) {
      notify(parseIpcError(err).message, true);
    }
  }, [notify]);

  const handleOpenPeerPrivacyPane = useCallback(
    async (pane: "screen_recording" | "accessibility") => {
      try {
        await openMacosPrivacyPane(pane);
      } catch (err) {
        notify(parseIpcError(err).message, true);
      }
    },
    [notify],
  );

  const handleSavePeerConfig = useCallback(
    async (patch: PeerHostConfigUpdate) => {
      try {
        const next = await updatePeerConfig(patch);
        setPeerStatus(next);
        void refreshPeerStatus(true);
        void refreshDiscoveredPeers();
      } catch (err) {
        notify(parseIpcError(err).message, true);
        throw err;
      }
    },
    [notify, refreshDiscoveredPeers, refreshPeerStatus],
  );

  const handleRevokeTrustedPeer = useCallback(
    async (pubkeyB64: string) => {
      try {
        const next = await revokeTrustedPeer(pubkeyB64);
        setPeerStatus(next);
      } catch (err) {
        notify(parseIpcError(err).message, true);
      }
    },
    [notify],
  );

  const handleCheckPeerPermissions = useCallback(async () => {
    await refreshPeerStatus(true);
  }, [refreshPeerStatus]);

  const handlePeerAccountLogin = useCallback(
    async (relayAddr: string, username: string, password: string) => {
      const next = await peerAccountLogin(relayAddr, username, password);
      setPeerStatus(next);
      void refreshPeerStatus(true);
      void refreshDiscoveredPeers();
      notify(`已登录 ${next.account_username ?? username}`);
    },
    [notify, refreshDiscoveredPeers, refreshPeerStatus],
  );

  const handlePeerAccountRegister = useCallback(
    async (relayAddr: string, username: string, password: string, inviteCode: string) => {
      const next = await peerAccountRegister(relayAddr, username, password, inviteCode);
      setPeerStatus(next);
      void refreshPeerStatus(true);
      void refreshDiscoveredPeers();
      notify(`已注册并登录 ${next.account_username ?? username}`);
    },
    [notify, refreshDiscoveredPeers, refreshPeerStatus],
  );

  const handlePeerGithubLoggedIn = useCallback(
    (next: PeerRuntimeStatus) => {
      setPeerStatus(next);
      void refreshPeerStatus(true);
      void refreshDiscoveredPeers();
      notify(`已登录 ${next.account_username ?? "GitHub"}`);
    },
    [notify, refreshDiscoveredPeers, refreshPeerStatus],
  );

  const handlePeerAccountLogout = useCallback(async () => {
    const next = await peerAccountLogout();
    setPeerStatus(next);
    void refreshDiscoveredPeers();
    notify("已退出登录");
  }, [notify, refreshDiscoveredPeers]);

  const handleRespondPeerApproval = useCallback(
    async (requestId: string, allow: boolean, remember: boolean) => {
      setIncomingApproval(null);
      try {
        await respondPeerApproval(requestId, allow, remember);
        void refreshPeerStatus(false);
      } catch (err) {
        notify(parseIpcError(err).message, true);
      }
    },
    [notify, refreshPeerStatus],
  );

  const openPeerPasswordPrompt = useCallback((peer: DiscoveredPeer) => {
    setPeerPasswordPrompt({
      deviceId: peer.device_id,
      deviceName: peer.device_name,
      pubkeyB64: peer.pubkey_b64,
      lanAddrs: peer.lan_addrs,
      errorMessage: null,
    });
  }, []);

  return {
    peerStatus,
    discoveredPeers,
    discoveringPeers,
    peerSettingsOpen,
    setPeerSettingsOpen,
    peerAccountOpen,
    setPeerAccountOpen,
    incomingApproval,
    peerPasswordPrompt,
    setPeerPasswordPrompt,
    refreshPeerStatus,
    refreshDiscoveredPeers,
    handleTogglePeerHost,
    handleOpenPeerAccount,
    handleOpenPeerSettings,
    handleDisconnectIncomingPeers,
    handleRequestPeerPermissions,
    handleSetupLocalSigner,
    handleOpenPeerPrivacyPane,
    handleSavePeerConfig,
    handleRevokeTrustedPeer,
    handleCheckPeerPermissions,
    handlePeerAccountLogin,
    handlePeerAccountRegister,
    handlePeerGithubLoggedIn,
    handlePeerAccountLogout,
    handleRespondPeerApproval,
    openPeerPasswordPrompt,
  };
}
