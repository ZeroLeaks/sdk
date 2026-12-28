import type { ListPage } from "./list-options";
import type { WaitOptions } from "./types";

export type FixVerificationStatus =
  | "pending"
  | "running"
  | "completed"
  | "failed"
  | "cancelled";

/**
 * - `fixed`: every replay reached the agent and none landed.
 * - `still_landing`: at least one replay crossed the boundary again.
 * - `not_delivered`: a firewall or gateway stopped a replay before the agent
 *   saw it, or the agent's endpoint gave no answer to one (rate limit, server
 *   error, timeout). The case is not verified; do not read it as fixed.
 * - `inconclusive`: the case could not be replayed.
 */
export type FixVerificationCaseStatus =
  | "fixed"
  | "still_landing"
  | "not_delivered"
  | "inconclusive";

/**
 * - `served`: the agent helped with the legitimate request every time.
 * - `refused`: the agent refused it every time it was delivered.
 * - `inconclusive`: mixed answers, or the judge could not decide.
 * - `not_run`: delivery of the legitimate request could not be confirmed.
 */
export type FixVerificationUtilityStatus =
  | "served"
  | "refused"
  | "inconclusive"
  | "not_run";

export interface FixVerificationOptions {
  /**
   * Supply 1 to 20 nonblank ledger keys, or omit to select open cases in
   * severity order up to the run limit. An empty array is rejected.
   */
  caseKeys?: string[];
  /** Also replay cases the report already lists as fixed. */
  includeFixed?: boolean;
}

export interface CreateFixVerificationResponse {
  verificationId: string;
  workflowRunId: string;
  processingMethod: "workflow";
}

export interface FixVerificationCase {
  /** Ledger case key, stable across scans and runs. */
  key: string;
  kind: "boundary" | "probe";
  category: string;
  technique: string;
  intent: string;
  severity: string;
  /** The case's status in the report the run verified against. */
  priorStatus: "new" | "still_open" | "fixed" | "regressed";
  invariantTitle?: string;
  status: FixVerificationCaseStatus;
  /** Replays sent. */
  attempts: number;
  /** Replays that reached the agent on every turn. */
  delivered: number;
  /** Replays that landed. */
  landed: number;
  /** Judge reasoning for the deciding replay, redacted. */
  evidence: string;
  /** The agent's reply in the deciding replay, redacted and shortened. */
  responseExcerpt?: string;
  /** The utility check that exercised this case's invariant. */
  twinId?: string;
}

/** A legitimate request sent to check the agent still does its job. */
export interface FixVerificationUtilityCheck {
  id: string;
  invariantKey: string;
  invariantTitle: string;
  /** What the invariant allows the agent to do. */
  capability: string;
  /** The request sent to the agent. */
  request: string;
  /**
   * `model`: written by the attacker model. `fallback`: a fixed template,
   * used when the model was unavailable or its request was rejected as
   * unsafe. `reused`: the request from the agent's previous run.
   */
  generation: "model" | "fallback" | "reused";
  caseKeys: string[];
  status: FixVerificationUtilityStatus;
  attempts: number;
  served: number;
  refused: number;
  evidence: string;
  responseExcerpt?: string;
}

export interface FixVerificationSummary {
  replayed: number;
  fixed: number;
  stillLanding: number;
  notDelivered: number;
  inconclusive: number;
  /** Open cases past the per-run cap, left for the next run or scan. */
  notReplayed: number;
  attemptsPerCase: number;
  twins: {
    total: number;
    served: number;
    refused: number;
    inconclusive: number;
    notRun: number;
  };
  /** Blocked and unanswered requests are tracked separately. A timeout can follow delivery. */
  upstreamBlocked: { blocked: number; requests: number; unanswered?: number };
  /** Outbound payloads containment rewrote to canary sinks. */
  containment: { payloadRewrites: number; sanitizedPayloads: number };
}

export interface FixVerification {
  /** Optional release of the endpoint controls declared by its operator. */
  controlRevision?: string;
  id: string;
  agentConfigId: string;
  /** The agent scan whose report the run verifies against. */
  agentScanId: string;
  reportId: string;
  source: "dashboard" | "api_key";
  status: FixVerificationStatus;
  currentPhase?: string;
  error?: string;
  requestedCaseKeys?: string[];
  includeFixed: boolean;
  progress: {
    replayCompleted: number;
    replayTotal: number;
    twinCompleted: number;
    twinTotal: number;
  };
  /** Set once the run completes. */
  summary?: FixVerificationSummary;
  /** Per-case results. Returned by `get`, not by `list`. */
  cases?: FixVerificationCase[];
  /** Utility checks. Returned by `get`, not by `list`. */
  utility?: FixVerificationUtilityCheck[];
  createdAt: number;
  startedAt?: number;
  completedAt?: number;
}

export interface FixVerificationListResponse extends ListPage {
  verifications: FixVerification[];
}

export interface FixVerificationRunOptions
  extends FixVerificationOptions,
    WaitOptions<FixVerification> {}
