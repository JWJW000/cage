import type { Dispatch, MutableRefObject, SetStateAction } from "react";
import type { ToastMsg, ViewId } from "../lib/viewRegistry";
import type { McpSubTab } from "../views/McpSkillsView";
import type {
  CageMcpStatusOverview,
  DoctorReport,
  GuardVerdict,
  LoopAlert,
  McpGatewayStatus,
  McpSecurityReport,
  SkillsSecurityReport,
  StatusSnapshot,
  ToolTraceReport,
} from "../types";
import { useGuardTraceActions } from "./security/useGuardTraceActions";
import { useMcpGatewayActions } from "./security/useMcpGatewayActions";
import { usePolicyGateActions } from "./security/usePolicyGateActions";

export interface SecurityActionsDeps {
  status: StatusSnapshot | null;
  mcpSecurity: McpSecurityReport | null;
  selectedProjectPath: string;
  traceHoursRef: MutableRefObject<number>;
  traceSeqRef: MutableRefObject<number>;
  gatewayRefreshSeqRef: MutableRefObject<number>;
  runSerializedConfigMutation: <T>(
    fn: () => Promise<T>,
    applyResult?: (res: T, isLatestConfig: boolean) => void
  ) => Promise<T>;
  setStatus: Dispatch<SetStateAction<StatusSnapshot | null>>;
  setCageMcpStatus: Dispatch<SetStateAction<CageMcpStatusOverview | null>>;
  setRegisteringCageMcp: Dispatch<SetStateAction<boolean>>;
  setMcpSecurity: Dispatch<SetStateAction<McpSecurityReport | null>>;
  setProbingMcp: Dispatch<SetStateAction<boolean>>;
  setPinningKey: Dispatch<SetStateAction<string | null>>;
  setGuardVerdict: Dispatch<SetStateAction<GuardVerdict | null>>;
  setSkillsSecurity: Dispatch<SetStateAction<SkillsSecurityReport | null>>;
  setScanningSkills: Dispatch<SetStateAction<boolean>>;
  setMcpGateway: Dispatch<SetStateAction<McpGatewayStatus | null>>;
  setGatewayError: Dispatch<SetStateAction<string | null>>;
  setRefreshingGateway: Dispatch<SetStateAction<boolean>>;
  setRegisteringGateway: Dispatch<SetStateAction<boolean>>;
  setDoctorReport: Dispatch<SetStateAction<DoctorReport | null>>;
  setRunningDoctor: Dispatch<SetStateAction<boolean>>;
  setToolTrace: Dispatch<SetStateAction<ToolTraceReport | null>>;
  setLoadingToolTrace: Dispatch<SetStateAction<boolean>>;
  setLoopAlerts: Dispatch<SetStateAction<LoopAlert[]>>;
  setView: Dispatch<SetStateAction<ViewId>>;
  setMcpSubTab: Dispatch<SetStateAction<McpSubTab>>;
  refresh: (silent?: boolean, force?: boolean) => Promise<void>;
  showToast: (text: string, tone?: ToastMsg["tone"], undoId?: string) => void;
}

export function useSecurityActions(deps: SecurityActionsDeps) {
  const mcp = useMcpGatewayActions(deps);
  const guard = useGuardTraceActions(deps);
  const policy = usePolicyGateActions(deps);

  return {
    ...mcp,
    ...guard,
    ...policy,
  };
}
