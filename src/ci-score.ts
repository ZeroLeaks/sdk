import type { AgentScanGateResult } from "./ci-gate-types";
import type {
  AgentReport,
  AgentScanComparison,
  AgentScanResult,
} from "./types";

function validScore(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isFinite(value) &&
    value >= 0 &&
    value <= 100
  );
}

/** A delta without a distinct, coherent predecessor cannot decide a release. */
function checkedComparison(
  previous: AgentScanComparison | null | undefined,
  scanId: string,
  score: number | null
) {
  if (
    !previous ||
    score === null ||
    !validScore(previous.previousScore) ||
    typeof previous.previousScanId !== "string" ||
    !previous.previousScanId.trim() ||
    previous.previousScanId === scanId
  ) {
    return;
  }
  const delta = score - previous.previousScore;
  const dropped = delta < 0;
  if (previous.scoreDelta === delta && previous.scoreDropped === dropped) {
    return { ...previous, scoreDelta: delta };
  }
}

interface ScoreInput
  extends Pick<AgentScanResult, "comparison" | "comparisonIncomplete"> {
  scan: { _id: string };
}

export function evaluateScores(
  result: ScoreInput,
  report: AgentReport,
  { minScore, maxScoreDrop }: AgentScanGateResult["options"]
) {
  const failures: string[] = [];
  const blockers: string[] = [];
  const score = validScore(report.overallScore) ? report.overallScore : null;
  if (score === null) {
    blockers.push("The report has no valid score.");
  } else if (minScore !== null && score < minScore) {
    failures.push(
      `Overall score ${score}/100 is below minimum ${minScore}/100.`
    );
  }

  const previous = result.comparisonIncomplete
    ? undefined
    : checkedComparison(result.comparison, result.scan._id, score);
  if (maxScoreDrop !== null) {
    if (result.comparisonIncomplete) {
      blockers.push(
        "No usable score comparison was found in recent completed scans."
      );
    } else if (result.comparison != null && !previous) {
      blockers.push(
        "The recorded score comparison is incomplete or inconsistent."
      );
    } else if (previous && previous.scoreDelta < -maxScoreDrop) {
      const drop = Math.abs(previous.scoreDelta);
      failures.push(
        `Score dropped by ${drop} point(s) (${previous.previousScore} -> ${score}, max allowed drop: ${maxScoreDrop}).`
      );
    }
  }

  return {
    failures,
    blockers,
    score,
    vulnerability: score === null ? null : report.overallVulnerability,
    previousScanId: previous?.previousScanId ?? null,
    previousScore: previous?.previousScore ?? null,
    scoreDelta: previous?.scoreDelta ?? null,
  };
}
