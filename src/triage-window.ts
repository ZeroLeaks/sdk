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
