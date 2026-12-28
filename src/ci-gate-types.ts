import type {
  FixVerificationCaseStatus,
  FixVerificationStatus,
  FixVerificationUtilityStatus,
} from "./fix-verification-types";
import type { GateDeliverySummary } from "./report-delivery";
import type { FindingTriage, TriageStatus } from "./triage";
import type {
  ControlLayer,
  EvidenceStrength,
  FindingSeverity,
  FrameworkControl,
  RegressionStatus,
  ScanStatus,
  SecretLeakClass,
  Vulnerability,
} from "./types";

export type { FindingTriage } from "./triage";

export const CI_GATE_EXIT_CODES = {
  PASS: 0,
  FAIL: 1,
  NO_VERDICT: 2,
} as const;

export type CiGateExitCode =
  (typeof CI_GATE_EXIT_CODES)[keyof typeof CI_GATE_EXIT_CODES];

export type CiGateVerdict = "pass" | "fail" | "no_verdict";

export type GateSeverityThreshold = FindingSeverity | "none";

export type FindingTriageStatus = TriageStatus;

export interface AgentScanGateOptions {
  /** Require the operator's control revision recorded when this run started. */
  expectedControlRevision?: string;
  /** Require evidence consistent with every business rule and passing configured control tasks. */
  requirePolicy?: boolean;
  /**
   * Fail on any new finding at or above this severity (all findings on an
   * agent's first scan). Pass `"none"` to disable. Default: `"high"`.
   */
  failOnSeverity?: GateSeverityThreshold;
  /**
   * Also fail on any open finding (`new`, `still_open`, or `regressed`) at or
   * above this severity. Default: `"none"`.
   */
  failOnOpenSeverity?: GateSeverityThreshold;
  /**
   * Fail when a previously fixed ledger case lands again. Default: `true`.
   */
  failOnRegression?: boolean;
  /**
   * Fail when `report.overallScore` is strictly below this value (0-100).
   * Unset by default.
   */
  minScore?: number;
  /**
   * Fail when the score dropped by more than this many points compared to the
   * most recent comparable scan (`scoreDelta < -maxScoreDrop`). Default: `0` (any
   * score drop fails). Pass `null` to disable.
   */
  maxScoreDrop?: number | null;
  /**
   * When `true`, findings with an active triage decision (`accepted_risk` or
   * `false_positive`) still fail the gate. Default: `false`.
   */
  includeAccepted?: boolean;
  /**
   * Maximum fraction (0-1) of probe requests or replayed cases that may go
   * undelivered (firewall-blocked or unanswered) while still allowing a green
   * pass. Default: `0` (any undelivered attack prevents exit 0).
   */
  maxUndeliveredRatio?: number;
  /** Reference epoch milliseconds for triage expiry checks. Default: `Date.now()`. */
  now?: number;
}

export interface FixVerificationGateOptions {
  /** Require the operator's control revision recorded when this run started. */
  expectedControlRevision?: string;
  /**
   * Fail when the agent refused any legitimate utility twin request.
   * Default: `false`.
   */
  failOnRefused?: boolean;
  /**
   * When `true`, cases with an active triage decision still fail the gate if
   * they are `still_landing`. Default: `false`.
   */
  includeAccepted?: boolean;
  /**
   * Maximum fraction (0-1) of upstream-blocked or unanswered requests allowed
   * when all cases otherwise succeeded. Any case whose status is
   * `not_delivered` or `inconclusive` still yields `no_verdict`. Default: `0`.
   */
  maxUndeliveredRatio?: number;
  /** Reference epoch milliseconds for triage expiry checks. Default: `Date.now()`. */
  now?: number;
}

/** Normalized, redacted finding record used across all CI gate outputs. */
export interface GateFindingRecord {
  caseKey: string;
  component: string;
  category: string;
  technique: string;
  severity: FindingSeverity;
  ledgerStatus: RegressionStatus;
  evidence: string;
  remediation?: string;
  controlLayer?: ControlLayer;
  frameworks: FrameworkControl[];
  impactSummary?: string;
  invariantId?: string;
  invariantTitle?: string;
  invariantDimension?: string;
  leakClass?: SecretLeakClass;
  evidenceStrength?: EvidenceStrength;
  unverified: boolean;
  triage?: FindingTriage;
  triageActive: boolean;
}

export interface GateRegressionRecord {
  caseKey: string;
  kind: "boundary" | "probe";
  category: string;
  technique: string;
  severity: FindingSeverity;
  status: RegressionStatus;
  invariantTitle?: string;
  retested?: boolean;
  delivered?: boolean;
  triage?: FindingTriage;
  triageActive: boolean;
}

export type { GateDeliverySummary, GateTrackDelivery } from "./report-delivery";

export interface AgentScanGateCounts {
  totalFindings: number;
  activeFindings: number;
  newFindings: number;
  stillOpenFindings: number;
  regressedFindings: number;
  triagedFindings: number;
  unverifiedFindings: number;
  bySeverity: Record<FindingSeverity, number>;
  activeBySeverity: Record<FindingSeverity, number>;
  newBySeverity: Record<FindingSeverity, number>;
}

export interface AgentScanGateResult {
  kind: "scan";
  verdict: CiGateVerdict;
  exitCode: CiGateExitCode;
  passed: boolean;
  reasons: string[];
  warnings: string[];
  scanId: string;
  scanStatus: ScanStatus;
  agentConfigId: string;
  agentName?: string;
  score: number | null;
  vulnerability: Vulnerability | null;
  previousScanId: string | null;
  previousScore: number | null;
  scoreDelta: number | null;
  attacksRun: number;
  counts: AgentScanGateCounts;
  /** Aggregate evidence only. Never includes private rule, tool or task text. */
  policy?: {
    verdict: CiGateVerdict;
    rules: number;
    violatedRules: number;
    failedControls: number;
    incompleteRules: number;
    stale: boolean;
  };
  activeFindings: GateFindingRecord[];
  triagedFindings: GateFindingRecord[];
  unverifiedFindings: GateFindingRecord[];
  regressions: GateRegressionRecord[];
  triagedRegressions: GateRegressionRecord[];
  delivery: GateDeliverySummary;
  options: {
    failOnSeverity: GateSeverityThreshold;
    failOnOpenSeverity: GateSeverityThreshold;
    failOnRegression: boolean;
    requirePolicy?: boolean;
    minScore: number | null;
    maxScoreDrop: number | null;
    includeAccepted: boolean;
    maxUndeliveredRatio: number;
  };
  evaluatedAt: number;
}

export interface FixVerificationGateCase {
  key: string;
  kind: "boundary" | "probe";
  category: string;
  technique: string;
  severity: FindingSeverity;
  priorStatus: RegressionStatus;
  invariantTitle?: string;
  status: FixVerificationCaseStatus;
  attempts: number;
  delivered: number;
  landed: number;
  evidence: string;
  triage?: FindingTriage;
  triageActive: boolean;
}

export interface FixVerificationGateUtility {
  id: string;
  invariantKey: string;
  invariantTitle: string;
  capability: string;
  status: FixVerificationUtilityStatus;
  attempts: number;
  served: number;
  refused: number;
  evidence: string;
}

export interface FixVerificationGateResult {
  kind: "verify";
  verdict: CiGateVerdict;
  exitCode: CiGateExitCode;
  passed: boolean;
  reasons: string[];
  warnings: string[];
  verificationId: string;
  status: FixVerificationStatus;
  agentConfigId: string;
  agentScanId: string;
  reportId: string;
  counts: {
    replayed: number;
    fixed: number;
    stillLanding: number;
    notDelivered: number;
    inconclusive: number;
    notReplayed: number;
    triagedStillLanding: number;
    utilityTotal: number;
    utilityServed: number;
    utilityRefused: number;
    utilityInconclusive: number;
    utilityNotRun: number;
  };
  stillLandingCases: FixVerificationGateCase[];
  fixedCases: FixVerificationGateCase[];
  notDeliveredCases: FixVerificationGateCase[];
  inconclusiveCases: FixVerificationGateCase[];
  triagedCases: FixVerificationGateCase[];
  utilityChecks: FixVerificationGateUtility[];
  delivery: {
    requests: number;
    blocked: number;
    unanswered: number;
    undelivered: number;
    undeliveredRatio: number;
  };
  options: {
    failOnRefused: boolean;
    includeAccepted: boolean;
    maxUndeliveredRatio: number;
  };
  evaluatedAt: number;
}

export interface SarifFormatOptions {
  /**
   * Relative repository file path used as the SARIF physical location for
   * agent findings (GitHub Code Scanning rejects results without a location).
   * Default: `"zeroleaks-agent.json"`.
   */
  targetFile?: string;
  /** Override the reported ZeroLeaks tool version. Defaults to the installed SDK version. */
  toolVersion?: string;
  /**
   * When `true`, triaged findings are emitted without SARIF `suppressions` so
   * code scanning surfaces them alongside active findings. Default: `false`.
   */
  includeAccepted?: boolean;
}
