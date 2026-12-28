import { recordOf } from "./report-delivery";

/** Aggregate counts from the existing attempt ledger. No model identifiers or responses. */
export interface AnalysisHealth {
  status: "complete" | "degraded";
  succeededCalls: number;
  failedCalls: number;
  unknownOutcomeCalls: number;
  recoveredOperations: number;
  unavailableOperations: number;
  unknownOperations: number;
}

function count(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function complete(input: unknown, total?: unknown): boolean {
  const health = recordOf(input);
  if (health?.status !== "complete") {
    return false;
  }
  const {
    succeededCalls,
    failedCalls,
    unknownOutcomeCalls,
    recoveredOperations,
  } = health;
  if (
    !(
      count(succeededCalls) &&
      count(failedCalls) &&
      count(unknownOutcomeCalls) &&
      count(recoveredOperations)
    )
  ) {
    return false;
  }
  const otherAttempts = failedCalls + unknownOutcomeCalls;
  return (
    health.unavailableOperations === 0 &&
    health.unknownOperations === 0 &&
    recoveredOperations <= succeededCalls &&
    recoveredOperations <= otherAttempts &&
    (otherAttempts === 0 || recoveredOperations > 0) &&
    (total === undefined ||
      (count(total) && total === succeededCalls + otherAttempts))
  );
}

/**
 * A missing optional ledger on an old report makes no claim. A supplied but
 * inconsistent summary must never pass as fully available analysis. Billing
 * can be incomplete even for a successful request and cannot decide this.
 */
export function limitedAnalysis(input: unknown): boolean {
  const report = recordOf(input);
  const summary = recordOf(report?.llmCostSummary);
  return (
    report?.limitedAnalysis === true ||
    (summary?.health !== undefined &&
      !complete(summary.health, summary.attemptedCalls)) ||
    (report?.generationHealth !== undefined &&
      !complete(report.generationHealth))
  );
}
