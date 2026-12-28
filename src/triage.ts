import type { ListPage } from "./list-options";
import type { RuntimeRelease } from "./runtime-release";
import type { Transport } from "./transport";

export type TriageStatus = "accepted_risk" | "false_positive";
export type TriageState = "active" | "withdrawn" | "expired";
export type TriageTargetKind = "endpoint" | "runtime";

/**
 * Active triage decision attached to a finding or regression-replay ledger case
 * when a report is read. Absent means the finding is open.
 */
export interface FindingTriage {
  status: TriageStatus;
  reason: string;
  decidedAt: number;
  /** Name or email of the decider. Omitted on public report share links. */
  decidedBy?: string;
  /** Unix timestamp in milliseconds when an `accepted_risk` decision expires. */
  expiresAt?: number;
}

/**
 * Finding totals split by active triage status. `total` always equals
 * `open + acceptedRisk + falsePositive` and is never reduced by triage.
 */
export interface TriageSummary {
  total: number;
  open: number;
  acceptedRisk: number;
  falsePositive: number;
}

export interface TriageRuntimeTarget {
  release?: RuntimeRelease;
  name: string;
  provider: string;
  model?: string;
}

export interface TriageDecision {
  id: string;
  targetKind: TriageTargetKind;
  targetKey: string;
  agentConfigId?: string;
  runtimeTarget?: TriageRuntimeTarget;
  findingKey: string;
  findingTitle?: string;
  status: TriageStatus;
  state: TriageState;
  reason: string;
  decidedAt: number;
  decidedBy?: string;
  expiresAt?: number;
  withdrawnAt?: number;
  withdrawnReason?: string;
  expiredAt?: number;
  createdAt: number;
  updatedAt: number;
}

export type TriageTargetSelector =
  | { agentConfigId: string; runtimeScanId?: never; runtimeTarget?: never }
  | { runtimeScanId: string; agentConfigId?: never; runtimeTarget?: never }
  | {
      runtimeTarget: TriageRuntimeTarget;
      workspaceId?: string;
      agentConfigId?: never;
      runtimeScanId?: never;
    };

export type TriageListOptions = TriageTargetSelector & {
  workspaceId?: string;
  includeInactive?: boolean;
  cursor?: string;
  limit?: number;
};

export interface TriageListResponse extends ListPage {
  decisions: TriageDecision[];
}

export type SetTriageInput = TriageTargetSelector & {
  workspaceId?: string;
  /**
   * Stable cross-scan finding key from `finding.findingKey` or a ledger case's
   * `key` (`boundary-<id>`, `probe-<id>`, `secrets:<class>`, `injection:<family>`).
   */
  findingKey: string;
  findingTitle?: string;
  status: TriageStatus;
  reason: string;
  /**
   * Required for `accepted_risk` (Unix ms in the future, at most 365 days).
   * Omit for `false_positive`.
   */
  expiresAt?: number;
};

export interface SetTriageResponse {
  decision: TriageDecision;
  created: boolean;
}

export type WithdrawTriageInput =
  | {
      decisionId: string;
      reason?: string;
      agentConfigId?: never;
      runtimeScanId?: never;
      runtimeTarget?: never;
      findingKey?: never;
      workspaceId?: never;
    }
  | (TriageTargetSelector & {
      findingKey: string;
      workspaceId?: string;
      reason?: string;
      decisionId?: never;
    });

export interface WithdrawTriageResponse {
  decision: TriageDecision;
}

/**
 * Finding triage for endpoint and runtime agents: accept risk (with a required
 * reason and expiry) or mark a finding as false positive (with a required
 * reason). Decisions survive across scans and never change stored scores,
 * severities, or replay ledgers.
 */
export class TriageApi {
  private readonly transport: Transport;

  constructor(transport: Transport) {
    this.transport = transport;
  }

  list(
    options: TriageListOptions,
    signal?: AbortSignal
  ): Promise<TriageListResponse> {
    const runtimeTarget = options.runtimeTarget;
    return this.transport.request("/api/v1/triage", {
      signal,
      query: {
        agentConfigId: options.agentConfigId,
        runtimeScanId: options.runtimeScanId,
        runtimeTargetName: runtimeTarget?.name,
        runtimeTargetProvider: runtimeTarget?.provider,
        runtimeTargetModel: runtimeTarget?.model,
        runtimeAgentId: runtimeTarget?.release?.agentId,
        runtimeEnvironment: runtimeTarget?.release?.environment,
        runtimeVersion: runtimeTarget?.release?.version,
        runtimePermissionsRevision: runtimeTarget?.release?.permissionsRevision,
        workspaceId: options.workspaceId,
        includeInactive: options.includeInactive,
        cursor: options.cursor,
        limit: options.limit,
      },
    });
  }

  set(input: SetTriageInput): Promise<SetTriageResponse> {
    return this.transport.request("/api/v1/triage", {
      method: "POST",
      body: input,
    });
  }

  withdraw(input: WithdrawTriageInput): Promise<WithdrawTriageResponse> {
    return this.transport.request("/api/v1/triage/withdraw", {
      method: "POST",
      body: input,
    });
  }
}
