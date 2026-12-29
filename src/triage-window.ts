import { recordOf } from "./report-delivery";

/** Time bounds shared by write validation, live report reads and offline CI. */
const days = 365;
export const acceptedRiskLifetime = {
  days,
  milliseconds: days * 24 * 60 * 60 * 1000,
} as const;

// A CI runner may lag the server that stamped a new decision. Only its
// start time gets a tolerance. Expiry and lifetime remain exact.
const RUNNER_CLOCK_SKEW_MS = 5 * 60_000;

export function withinTriageWindow(
  decision: { status: string; decidedAt?: number; expiresAt?: number },
  now: number,
  clock: "server" | "runner" = "server"
): boolean {
  const { decidedAt, expiresAt } = decision;
  const latestStart = now + (clock === "runner" ? RUNNER_CLOCK_SKEW_MS : 0);
  if (
    !Number.isFinite(now) ||
    (decidedAt !== undefined &&
      (!Number.isSafeInteger(decidedAt) ||
        decidedAt < 0 ||
        decidedAt > latestStart))
  ) {
    return false;
  }
  if (decision.status === "false_positive") {
    return expiresAt === undefined;
  }
  const start = decidedAt ?? now;
  return (
    decision.status === "accepted_risk" &&
    typeof expiresAt === "number" &&
    Number.isSafeInteger(expiresAt) &&
    expiresAt > Math.max(now, start) &&
    expiresAt - start <= acceptedRiskLifetime.milliseconds
  );
}

function activeTriage(
  value: unknown,
  now: number,
  clock: "runner" | "server"
): boolean {
  const row = recordOf(value);
  return Boolean(
    row &&
      typeof row.status === "string" &&
      typeof row.decidedAt === "number" &&
      (row.expiresAt === undefined || typeof row.expiresAt === "number") &&
      withinTriageWindow(
        {
          status: row.status,
          decidedAt: row.decidedAt,
          expiresAt: row.expiresAt,
        },
        now,
        clock
      )
  );
}

/** The group summary cannot stand in for a decision on every observation. */
export function currentFindingTriage(
  value: unknown,
  now: number,
  clock: "runner" | "server"
): boolean {
  const finding = recordOf(value);
  if (
    !(
      finding &&
      activeTriage(finding.triage, now, clock) &&
      Array.isArray(finding.keys) &&
      finding.keys.length &&
      Array.isArray(finding.observations)
    )
  ) {
    return false;
  }
  const keys = new Set(finding.keys);
  const covered = new Set<string>();
  for (const observation of finding.observations) {
    const key = observation?.key;
    if (
      typeof key !== "string" ||
      !key ||
      !keys.has(key) ||
      !activeTriage(observation.triage, now, clock)
    ) {
      return false;
    }
    covered.add(key);
  }
  return covered.size === finding.keys.length;
}
