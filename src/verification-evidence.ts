import { validCaseKeys } from "./verification-selection";

/** A pass needs the complete replay record, not just a summary on a list row. */
export const REPLAY_ATTEMPTS = 3;
export const TWIN_ATTEMPTS = 2;

interface ReplayEvidence {
  key: string;
  kind: string;
  priorStatus: string;
  twinId?: string;
  status: string;
  delivered: number;
  attempts: number;
  landed: number;
}

/** Both CI formats must distinguish an absent reply from proof the request was stopped. */
export function unconfirmedReplayNote(
  item: Pick<ReplayEvidence, "attempts" | "delivered">
): string {
  return `Delivery confirmed for ${item.delivered} of ${item.attempts} replays. The fix remains unverified.`;
}

interface TwinEvidence {
  id: string;
  invariantKey: string;
  status: string;
  caseKeys: string[];
  attempts: number;
  served: number;
  refused: number;
}

interface RecordedTotals {
  replayed: number;
  fixed: number;
  stillLanding: number;
  notDelivered: number;
  inconclusive: number;
  attemptsPerCase: number;
  notReplayed: number;
  twins: {
    total: number;
    served: number;
    refused: number;
    inconclusive: number;
    notRun: number;
  };
  upstreamBlocked: { requests: number; blocked: number; unanswered?: number };
}

function count(value: number): boolean {
  return Number.isSafeInteger(value) && value >= 0;
}

/** The dashboard, release gate and history need a dated, completed result. */
export function hasVerificationCompletion<
  T extends { status: string; createdAt: number; completedAt?: number },
>(run: T): run is T & { status: "completed"; completedAt: number } {
  return (
    run.status === "completed" &&
    count(run.createdAt) &&
    run.completedAt !== undefined &&
    count(run.completedAt) &&
    run.completedAt >= run.createdAt
  );
}

function nonempty(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function consistentCase(item: ReplayEvidence): boolean {
  if (
    !(
      nonempty(item?.key) &&
      (item.kind === "boundary" || item.kind === "probe") &&
      ["new", "regressed", "fixed", "still_open"].includes(item.priorStatus) &&
      count(item.delivered) &&
      count(item.attempts) &&
      count(item.landed)
    ) ||
    item.attempts > REPLAY_ATTEMPTS ||
    item.delivered > item.attempts ||
    item.landed > item.delivered
  ) {
    return false;
  }
  if (item.landed > 0) {
    return item.status === "still_landing";
  }
  if (item.attempts === 0) {
    return item.status === "inconclusive";
  }
  if (item.delivered < REPLAY_ATTEMPTS) {
    return item.status === "not_delivered" || item.status === "inconclusive";
  }
  return item.status === "fixed" || item.status === "inconclusive";
}

function consistentTwin(twin: TwinEvidence, keys: Set<string>): boolean {
  if (
    !(
      nonempty(twin?.id) &&
      nonempty(twin.invariantKey) &&
      count(twin.served) &&
      count(twin.refused) &&
      count(twin.attempts)
    ) ||
    twin.attempts > TWIN_ATTEMPTS ||
    twin.served + twin.refused > twin.attempts ||
    !Array.isArray(twin.caseKeys) ||
    !twin.caseKeys.length ||
    !twin.caseKeys.every((key) => keys.has(key))
  ) {
    return false;
  }
  switch (twin.status) {
    case "served":
      return twin.served === TWIN_ATTEMPTS;
    case "refused":
      return twin.refused > 0 && twin.served === 0;
    case "not_run":
      return twin.refused + twin.served === 0;
    case "inconclusive":
      return true;
    default:
      return false;
  }
}

/** Evaluate independently readable rows when another section of the record is broken. */
export function readableOutcomes<
  T extends ReplayEvidence,
  U extends TwinEvidence,
>(cases: T[] | undefined, checks: U[] | undefined) {
  const replays = Array.isArray(cases) ? cases.filter(consistentCase) : [];
  const keys = new Set(replays.map((item) => item.key));
  const utility = Array.isArray(checks)
    ? checks.filter((item) => consistentTwin(item, keys))
    : [];
  return { replays, utility };
}

interface Selection {
  requestedCaseKeys?: string[];
  includeFixed?: boolean;
}

/** A verification result must cover the requested set even on a standalone SDK read. */
function coversSelection(
  cases: ReplayEvidence[],
  selection: Selection,
  omitted: number
) {
  const requested = selection.requestedCaseKeys;
  if (
    selection.includeFixed === false &&
    cases.some((item) => item.priorStatus === "fixed")
  ) {
    return false;
  }
  if (requested === undefined) {
    return true;
  }
  if (!validCaseKeys(requested)) {
    return false;
  }
  const expected = new Set(requested);
  return (
    expected.size === requested.length &&
    expected.size === cases.length + omitted &&
    cases.every(({ key }) => expected.has(key))
  );
}

/** Each optional case pointer must agree with the legitimate request referencing it. */
function consistentLinks(cases: ReplayEvidence[], checks: TwinEvidence[]) {
  const keys = new Set(cases.map((item) => item.key));
  const linked = new Map<string, string>();
  if (
    keys.size !== cases.length ||
    !checks.every((item) => consistentTwin(item, keys)) ||
    new Set(checks.map(({ id }) => id)).size !== checks.length ||
    new Set(checks.map(({ invariantKey }) => invariantKey)).size !==
      checks.length
  ) {
    return false;
  }
  for (const twin of checks) {
    for (const key of twin.caseKeys) {
      if (linked.has(key)) {
        return false;
      }
      linked.set(key, twin.id);
    }
  }
  return cases.every(
    (item) => item.twinId === undefined || linked.get(item.key) === item.twinId
  );
}

function matchingCounts(
  rows: { status: string }[],
  expected: Record<string, number>
): boolean {
  return Object.entries(expected).every(
    ([status, n]) => rows.filter((row) => row.status === status).length === n
  );
}

export function consistentVerification(
  summary: RecordedTotals,
  cases: ReplayEvidence[] | undefined,
  twins: TwinEvidence[] | undefined,
  selection: Selection = {}
): boolean {
  const checks = twins === undefined ? [] : twins;
  const totals = summary?.twins;
  const upstream = summary?.upstreamBlocked;
  if (
    !(
      totals &&
      upstream &&
      count(upstream.blocked) &&
      count(upstream.requests) &&
      count(upstream.unanswered === undefined ? 0 : upstream.unanswered)
    ) ||
    upstream.blocked + (upstream.unanswered ?? 0) > upstream.requests ||
    summary.attemptsPerCase !== REPLAY_ATTEMPTS ||
    !count(summary.notReplayed) ||
    !Array.isArray(cases) ||
    !cases.length ||
    !cases.every(consistentCase) ||
    cases.length !== summary.replayed ||
    !Array.isArray(checks) ||
    totals.total !== checks.length
  ) {
    return false;
  }
  return (
    coversSelection(cases, selection, summary.notReplayed) &&
    consistentLinks(cases, checks) &&
    matchingCounts(cases, {
      fixed: summary.fixed,
      still_landing: summary.stillLanding,
      not_delivered: summary.notDelivered,
      inconclusive: summary.inconclusive,
    }) &&
    matchingCounts(checks, {
      served: totals.served,
      refused: totals.refused,
      inconclusive: totals.inconclusive,
      not_run: totals.notRun,
    })
  );
}
