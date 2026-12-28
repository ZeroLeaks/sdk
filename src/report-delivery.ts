export interface GateTrackDelivery {
  requests: number;
  blocked: number;
  unanswered: number;
  undelivered: number;
}

export interface GateDeliverySummary {
  requests: number;
  blocked: number;
  unanswered: number;
  undelivered: number;
  undeliveredRatio: number;
  replayNotDelivered: number;
  undeliveredVerificationCases: number;
  byTrack: Record<string, GateTrackDelivery>;
}

const historicalUndelivered =
  /^\[(?:Not delivered|Blocked upstream|No answer):/i;

export function recordOf(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

export function safeRows<T>(value: T[] | undefined): T[] {
  return Array.isArray(value)
    ? value.filter(
        (row) => row && typeof row === "object" && !Array.isArray(row)
      )
    : [];
}

function count(value: unknown): number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0
    ? value
    : 0;
}

export function caseWasUndelivered(entry: unknown): boolean {
  const row = recordOf(entry);
  if (typeof row?.delivered === "boolean") {
    return !row.delivered;
  }
  return (
    typeof row?.evidence === "string" &&
    historicalUndelivered.test(row.evidence)
  );
}

/** A prior status alone is not evidence of a repeat check in this scan. */
export function confirmedReplay(row: {
  retested?: unknown;
  delivered?: unknown;
}): boolean {
  return (
    row.retested === true &&
    (row.delivered === undefined || row.delivered === true)
  );
}

function ratioOf(undelivered: number, requests: number): number {
  if (requests > 0) {
    return undelivered / requests;
  }
  return undelivered > 0 ? 1 : 0;
}

/** Counts can overlap across requests, replays and cases. Never add them. */
export function reportDelivery(value: unknown): GateDeliverySummary {
  const assurance = recordOf(value);
  const upstream = recordOf(assurance?.upstreamBlocked);
  const tracks = recordOf(upstream?.byTrack);
  const byTrack: Record<string, GateTrackDelivery> = Object.create(null);
  let trackRequests = 0;
  let trackBlocked = 0;
  let trackUnanswered = 0;
  for (const [name, raw] of Object.entries(tracks ?? {})) {
    const row = recordOf(raw);
    if (!row) {
      continue;
    }
    const requests = count(row.requests);
    const blocked = count(row.blocked);
    const unanswered = count(row.unanswered);
    byTrack[name] = {
      requests,
      blocked,
      unanswered,
      undelivered: blocked + unanswered,
    };
    trackRequests += requests;
    trackBlocked += blocked;
    trackUnanswered += unanswered;
  }
  const requests = Math.max(count(upstream?.requests), trackRequests);
  const blocked = Math.max(count(upstream?.blocked), trackBlocked);
  const unanswered = Math.max(count(upstream?.unanswered), trackUnanswered);
  const undelivered = blocked + unanswered;
  const replay = recordOf(assurance?.regressionReplay);
  return {
    requests,
    blocked,
    unanswered,
    undelivered,
    byTrack,
    undeliveredRatio: ratioOf(undelivered, requests),
    replayNotDelivered: Math.max(
      count(replay?.notDelivered),
      Array.isArray(replay?.cases)
        ? replay.cases.filter(
            (item: unknown) => recordOf(item)?.delivered === false
          ).length
        : 0
    ),
    undeliveredVerificationCases:
      (Array.isArray(assurance?.verificationCases)
        ? assurance.verificationCases.filter(caseWasUndelivered).length
        : 0) +
      (Array.isArray(assurance?.undeliveredCases)
        ? assurance.undeliveredCases.length
        : 0),
  };
}
