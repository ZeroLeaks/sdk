import { redactSensitiveText } from "./ci-redact";
import { validControlRevision } from "./control-revision";
import type {
  FixVerification,
  FixVerificationUtilityStatus,
} from "./fix-verification-types";
import { confirmedReplay } from "./report-delivery";
import { usableBaseline } from "./report-integrity";
import type {
  AgentScanResult,
  RegressionReplay,
  RegressionStatus,
  ShieldPolicyEnforcement,
} from "./types";
import {
  consistentVerification,
  hasVerificationCompletion,
} from "./verification-evidence";

export interface RemediationAssignment {
  caseKey: string;
  /** A non-secret issue identifier, never a URL, email address or ticket body. */
  ticketId: string;
  assignedAt: number;
  /** The applicable enforcement path from the report's Shield policy coverage. */
  enforcement: ShieldPolicyEnforcement;
}

export interface ControlDeployment {
  controlRevision: string;
  deploymentId: string;
  deployedAt: number;
}

export interface RemediationHistoryInput {
  agentConfigId: string;
  /** Full endpoint scan reads and verification reads for one agent, in any order. */
  scans: readonly AgentScanResult[];
  verifications: readonly FixVerification[];
  /** Supplied by your change and issue trackers. ZeroLeaks does not check these systems. */
  assignments?: readonly RemediationAssignment[];
  deployments?: readonly ControlDeployment[];
}

export interface RemediationEvent {
  kind: "scan" | "verification";
  id: string;
  at: number;
  status: "open" | "fixed" | "verified" | "inconclusive";
  /** A declaration made at launch. A match is correlation, not attestation. */
  controlRevision?: string;
  deploymentId?: string;
  utility?: FixVerificationUtilityStatus;
  /** Use as an idempotency key. The SDK never contacts a tracker. */
  reopenKey?: string;
}

export interface RemediationCaseHistory {
  caseKey: string;
  assignment?: RemediationAssignment;
  status: "open" | "verified_pending_scan" | "fixed";
  events: RemediationEvent[];
  timeToVerifiedFixMs?: number;
  /** Only subsequent launches with a different declared control revision count. */
  laterRelease: "unobserved" | "held" | "recurred";
}

export interface RemediationHistory {
  cases: RemediationCaseHistory[];
  /** Missing, invalid, stale or incomplete runs cannot advance a case. */
  excludedRuns: number;
  verifiedCases: number;
  medianTimeToVerifiedFixMs: number | null;
  followedOnLaterRelease: number;
  recurredOnLaterRelease: number;
  recurrenceRate: number | null;
}

interface StoredCase {
  history: RemediationCaseHistory;
  lastObservedAt: number;
  firstVerification?: RemediationEvent;
}

type Entry =
  | { kind: "scan"; id: string; at: number; scan: AgentScanResult }
  | { kind: "verification"; id: string; at: number; run: FixVerification };

const keyPattern = /^[A-Za-z0-9][A-Za-z0-9:._-]{0,127}$/;
function identifier(value: string): string {
  if (
    typeof value !== "string" ||
    !keyPattern.test(value) ||
    redactSensitiveText(value) !== value
  ) {
    throw new TypeError("Use non-secret identifiers for release history.");
  }
  return value;
}

function timestamp(time: number | undefined): time is number {
  return typeof time === "number" && Number.isSafeInteger(time) && time >= 0;
}

// API reads include live triage and configuration. Only the evidence that
// determines a case's history should participate in duplicate detection.
function decisionIdentity(entry: Entry): string {
  if (entry.kind === "scan") {
    const { scan, report } = entry.scan;
    const assurance = report?.boundaryAssurance;
    const replay = assurance?.regressionReplay;
    const rows = replay?.cases;
    return JSON.stringify([
      scan.createdAt,
      entry.at,
      assurance?.controlRevision,
      usableBaseline(report),
      replay?.replayed,
      replay?.fixed,
      replay?.stillOpen,
      replay?.regressed,
      Array.isArray(rows)
        ? rows
            .map((item) =>
              JSON.stringify([
                item?.key,
                item?.status,
                item?.retested,
                item?.delivered,
              ])
            )
            .sort()
        : null,
    ]);
  }
  const { run } = entry;
  const { summary, cases, utility } = run;
  return JSON.stringify([
    run.agentScanId,
    run.reportId,
    run.createdAt,
    entry.at,
    run.controlRevision,
    run.includeFixed,
    Array.isArray(run.requestedCaseKeys)
      ? [...run.requestedCaseKeys].sort()
      : null,
    Boolean(summary && consistentVerification(summary, cases, utility, run)),
    summary?.notReplayed,
    summary?.upstreamBlocked?.requests,
    summary?.upstreamBlocked?.blocked,
    summary?.upstreamBlocked?.unanswered ?? 0,
    Array.isArray(cases)
      ? cases
          .map((item) =>
            JSON.stringify([
              item?.key,
              item?.priorStatus,
              item?.kind,
              item?.status,
              item?.twinId,
              item?.attempts,
              item?.delivered,
              item?.landed,
            ])
          )
          .sort()
      : null,
    Array.isArray(utility)
      ? utility
          .map((item) =>
            JSON.stringify([
              item?.id,
              item?.invariantKey,
              item?.status,
              item?.attempts,
              item?.served,
              item?.refused,
              Array.isArray(item?.caseKeys) ? [...item.caseKeys].sort() : null,
            ])
          )
          .sort()
      : [],
  ]);
}

function addEntry(entries: Map<string, Entry>, entry: Entry) {
  const key = `${entry.kind}/${identifier(entry.id)}`;
  const existing = entries.get(key);
  if (existing) {
    if (decisionIdentity(existing) !== decisionIdentity(entry)) {
      throw new TypeError("Conflicting copies of a release record.");
    }
    return;
  }
  entries.set(key, entry);
}

function orderedEntries(input: RemediationHistoryInput) {
  const entries = new Map<string, Entry>();
  const assertAgent = (config: string) => {
    if (config !== input.agentConfigId) {
      throw new TypeError("Supply history for one endpoint agent at a time.");
    }
  };
  let excludedRuns = 0;
  for (const scan of input.scans) {
    assertAgent(scan.scan.agentConfigId);
    const { _id, status, createdAt, completedAt } = scan.scan;
    if (
      status !== "completed" ||
      !timestamp(completedAt) ||
      !timestamp(createdAt) ||
      completedAt < createdAt
    ) {
      excludedRuns++;
      continue;
    }
    addEntry(entries, { kind: "scan", id: _id, at: completedAt, scan });
  }
  for (const run of input.verifications) {
    assertAgent(run.agentConfigId);
    if (!hasVerificationCompletion(run)) {
      excludedRuns++;
      continue;
    }
    addEntry(entries, {
      kind: "verification",
      id: run.id,
      at: run.completedAt,
      run,
    });
  }
  const sorted = Array.from(entries.values()).sort(
    (a, b) =>
      a.at - b.at || a.kind.localeCompare(b.kind) || a.id.localeCompare(b.id)
  );
  return { sorted, excludedRuns };
}

function releaseFacts(
  revision: string | undefined,
  startedAt: number,
  deployments: ControlDeployment[]
) {
  if (!(revision && validControlRevision(revision))) {
    return {};
  }
  // A prior deployment of the same revision may already have been superseded.
  const latest = deployments.find((item) => item.deployedAt <= startedAt);
  return {
    controlRevision: revision,
    ...(latest?.controlRevision === revision
      ? { deploymentId: latest.deploymentId }
      : {}),
  };
}

function trackerContext(input: RemediationHistoryInput) {
  const assignments = new Map<string, RemediationAssignment>();
  for (const {
    caseKey,
    ticketId,
    enforcement,
    assignedAt,
  } of input.assignments ?? []) {
    if (
      !timestamp(assignedAt) ||
      assignments.has(caseKey) ||
      !["policy", "with_code", "elsewhere"].includes(enforcement)
    ) {
      throw new TypeError(
        "Supply one dated issue assignment per case with its enforcement path."
      );
    }
    assignments.set(identifier(caseKey), {
      caseKey,
      ticketId: identifier(ticketId),
      enforcement,
      assignedAt,
    });
  }
  const deployments = [...(input.deployments ?? [])].sort(
    (a, b) => b.deployedAt - a.deployedAt
  );
  let lastTime: number | undefined;
  for (const row of deployments) {
    if (
      !(
        timestamp(row.deployedAt) && validControlRevision(row.controlRevision)
      ) ||
      row.deployedAt === lastTime
    ) {
      throw new TypeError("Supply unambiguous dated control deployments.");
    }
    identifier(row.deploymentId);
    lastTime = row.deployedAt;
  }
  return { assignments, deployments };
}

function recordEvent(
  item: StoredCase,
  event: RemediationEvent,
  agentConfigId: string
) {
  const { history, firstVerification } = item;
  // Only observed outcomes can reopen a ticket. A carried ledger status cannot.
  if (event.status === "open" && history.status !== "open") {
    event.reopenKey = [
      agentConfigId,
      history.caseKey,
      event.kind,
      event.id,
    ].join("/");
  }
  if (event.status === "verified" && !firstVerification) {
    item.firstVerification = event;
    history.timeToVerifiedFixMs = event.at - history.events[0].at;
  }
  if (
    firstVerification?.controlRevision &&
    event.controlRevision &&
    event.controlRevision !== firstVerification.controlRevision &&
    event.at > firstVerification.at &&
    event.status !== "inconclusive"
  ) {
    if (event.status === "open") {
      history.laterRelease = "recurred";
    } else if (history.laterRelease === "unobserved") {
      history.laterRelease = "held";
    }
  }
  if (event.status !== "inconclusive") {
    item.lastObservedAt = event.at;
    history.status =
      event.status === "verified" ? "verified_pending_scan" : event.status;
  }
  history.events.push(event);
}

interface LedgerContext {
  cases: Map<string, StoredCase>;
  assignments: Map<string, RemediationAssignment>;
  deployments: ControlDeployment[];
  latest?: { scanId: string; at: number; keys: Map<string, RegressionStatus> };
}

// A capped ledger can omit verdicts. If the totals cannot cover even the
// listed replays, we cannot tell which claimed fixes actually arrived.
function supportsFixedReplays(replay: RegressionReplay): boolean {
  const delivered = replay.cases.filter(confirmedReplay);
  const listed = (status: RegressionStatus): number =>
    delivered.filter((row) => row.status === status).length;
  const fixed = listed("fixed");
  if (replay.fixed !== undefined && replay.fixed < fixed) {
    return false;
  }
  const required =
    (replay.fixed ?? fixed) +
    Math.max(replay.stillOpen ?? 0, listed("still_open")) +
    (replay.regressed ?? listed("regressed"));
  return replay.replayed === undefined || replay.replayed >= required;
}

function observedInScan(
  row: RegressionReplay["cases"][number],
  item: StoredCase | undefined,
  startedAt: number,
  canConfirmFixes: boolean
): boolean {
  if (row.status === "new") {
    return row.retested !== false && row.delivered !== false;
  }
  if (!confirmedReplay(row)) {
    return false;
  }
  // A scan finishing later may already have been running when the case
  // was last observed. Its replay cannot establish a subsequent fix.
  if (row.status === "fixed") {
    return (
      canConfirmFixes && item !== undefined && startedAt >= item.lastObservedAt
    );
  }
  return true;
}

function recordScan(
  context: LedgerContext,
  entry: Extract<Entry, { kind: "scan" }>
) {
  // Even a partial later report supersedes earlier verification baselines.
  context.latest = undefined;
  const { report, scan } = entry.scan;
  const data = report?.boundaryAssurance;
  const replay = data?.regressionReplay;
  if (
    !usableBaseline(report) ||
    report?.incompleteEvidence ||
    !replay?.cases ||
    new Set(replay.cases.map((item) => item.key)).size !== replay.cases.length
  ) {
    return false;
  }
  const canConfirmFixes = supportsFixedReplays(replay);
  const keys = new Map<string, RegressionStatus>();
  context.latest = { scanId: entry.id, at: entry.at, keys };
  const facts = releaseFacts(
    data?.controlRevision,
    scan.createdAt,
    context.deployments
  );
  for (const row of replay.cases) {
    const key = identifier(row.key);
    if (!["new", "still_open", "regressed", "fixed"].includes(row.status)) {
      continue;
    }
    keys.set(key, row.status);
    let item = context.cases.get(key);
    const observed = observedInScan(row, item, scan.createdAt, canConfirmFixes);
    if (!item) {
      if (!observed) {
        continue;
      }
      item = {
        lastObservedAt: entry.at,
        history: {
          caseKey: key,
          assignment: context.assignments.get(key),
          events: [],
          status: "open",
          laterRelease: "unobserved",
        },
      };
      context.cases.set(key, item);
    }
    const status = row.status === "fixed" ? "fixed" : "open";
    recordEvent(
      item,
      {
        ...facts,
        kind: "scan",
        at: entry.at,
        id: entry.id,
        status: observed ? status : "inconclusive",
      },
      scan.agentConfigId
    );
  }
  return true;
}

function recordVerification(
  context: LedgerContext,
  entry: Extract<Entry, { kind: "verification" }>
) {
  const { run } = entry;
  const { latest } = context;
  if (
    !latest ||
    latest.scanId !== run.agentScanId ||
    latest.at > run.createdAt ||
    !run.summary ||
    !run.cases ||
    !consistentVerification(run.summary, run.cases, run.utility, run) ||
    run.cases.some((item) => latest.keys.get(item.key) !== item.priorStatus)
  ) {
    return false;
  }
  const facts = releaseFacts(
    run.controlRevision,
    run.createdAt,
    context.deployments
  );
  for (const row of run.cases) {
    const item = context.cases.get(row.key);
    if (!item) {
      continue;
    }
    const checks =
      run.utility?.filter((check) => check.caseKeys.includes(row.key)) ?? [];
    const status = row.status === "fixed" ? "verified" : "inconclusive";
    recordEvent(
      item,
      {
        ...facts,
        kind: "verification",
        at: entry.at,
        id: entry.id,
        status: row.status === "still_landing" ? "open" : status,
        utility: checks.length === 1 ? checks[0].status : "not_run",
      },
      run.agentConfigId
    );
  }
  return true;
}

function median(sorted: number[]) {
  const high = Math.floor(sorted.length / 2);
  const low = Math.floor((sorted.length - 1) / 2);
  return sorted.length ? (sorted[high] + sorted[low]) / 2 : null;
}

/**
 * Offline history of supplied evidence, including revisions the caller declared.
 * The first observed open case starts the clock. An on-demand verification
 * with complete results stops it. The permitted request has its own outcome.
 * A fix stays provisional until a later scan confirms delivery for the same
 * case. Overlapping scans and contradictory replay totals cannot confirm it.
 * No tracker, deployment system or agent is contacted.
 */
export function summarizeRemediationHistory(
  input: RemediationHistoryInput
): RemediationHistory {
  identifier(input.agentConfigId);
  const context: LedgerContext = { ...trackerContext(input), cases: new Map() };
  const entries = orderedEntries(input);
  let excludedRuns = entries.excludedRuns;
  for (const entry of entries.sorted) {
    const recorded =
      entry.kind === "scan"
        ? recordScan(context, entry)
        : recordVerification(context, entry);
    if (!recorded) {
      excludedRuns++;
    }
  }
  const cases = Array.from(context.cases.values(), (item) => item.history);
  const times = cases
    .flatMap((row) =>
      row.timeToVerifiedFixMs === undefined ? [] : [row.timeToVerifiedFixMs]
    )
    .sort((a, b) => a - b);
  const followed = cases.filter((row) => row.laterRelease !== "unobserved");
  const recurred = followed.filter((row) => row.laterRelease === "recurred");
  return {
    cases,
    excludedRuns,
    verifiedCases: times.length,
    medianTimeToVerifiedFixMs: median(times),
    followedOnLaterRelease: followed.length,
    recurredOnLaterRelease: recurred.length,
    recurrenceRate: followed.length ? recurred.length / followed.length : null,
  };
}
