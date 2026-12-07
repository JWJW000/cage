import type { Dispatch, MutableRefObject, SetStateAction } from "react";
import type { ToastMsg, ViewId } from "../lib/viewRegistry";
import type { RuntimeTab } from "../views/RuntimeView";
import type {
  AttentionEvent,
  LiveSessionsReport,
  OrphanProcess,
  PendingApprovalRequest,
  SessionReplayReport,
  SessionSearchReport,
  StatusSnapshot,
  WorktreeRadarReport,
} from "../types";
import type { RunSerializedConfigMutation } from "./useConfigSaver";
import { useCheckpointActions } from "./runtime/useCheckpointActions";
import { useProcessApprovalActions } from "./runtime/useProcessApprovalActions";
import { useWorktreeSessionActions } from "./runtime/useWorktreeSessionActions";

export interface RuntimeActionsDeps {
  status: StatusSnapshot | null;
  orphans: OrphanProcess[];
  liveSessions: LiveSessionsReport | null;
  pendingApprovals: PendingApprovalRequest[];
  worktreeRadar: WorktreeRadarReport | null;
  selectedProjectPath: string;
  approvalEventEpochRef: MutableRefObject<number>;
  runSerializedConfigMutation: RunSerializedConfigMutation;
  setStatus: Dispatch<SetStateAction<StatusSnapshot | null>>;
  setOrphans: Dispatch<SetStateAction<OrphanProcess[]>>;
  setAttentionEvents: Dispatch<SetStateAction<AttentionEvent[]>>;
  setPendingApprovals: Dispatch<SetStateAction<PendingApprovalRequest[]>>;
  setLiveSessions: Dispatch<SetStateAction<LiveSessionsReport | null>>;
  setWorktreeRadar: Dispatch<SetStateAction<WorktreeRadarReport | null>>;
  setLoadingWorktrees: Dispatch<SetStateAction<boolean>>;
  setSessionSearch: Dispatch<SetStateAction<SessionSearchReport | null>>;
  setSearchingSessions: Dispatch<SetStateAction<boolean>>;
  setActiveReplay: Dispatch<SetStateAction<SessionReplayReport | null>>;
  setActiveReplayRef: Dispatch<SetStateAction<string | null>>;
  setLoadingReplay: Dispatch<SetStateAction<boolean>>;
  setView: Dispatch<SetStateAction<ViewId>>;
  setRuntimeSubTab: Dispatch<SetStateAction<RuntimeTab>>;
  refresh: (silent?: boolean, force?: boolean) => Promise<void>;
  showToast: (text: string, tone?: ToastMsg["tone"], undoId?: string) => void;
}

export function useRuntimeActions(deps: RuntimeActionsDeps) {
  const proc = useProcessApprovalActions(deps);
  const wt = useWorktreeSessionActions(deps);
  const cp = useCheckpointActions(deps);

  return {
    ...proc,
    ...wt,
    ...cp,
  };
}
