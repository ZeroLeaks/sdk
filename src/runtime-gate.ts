import { evaluateScanEvidence } from "./ci-gate";
import {
  type AgentScanGateOptions,
  type AgentScanGateResult,
  CI_GATE_EXIT_CODES,
} from "./ci-gate-types";
import { assertGateOptions } from "./ci-options";
import {
  checkedRuntimeComparison,
  type RuntimeComparison,
  type RuntimeRelease,
  sameRelease,
} from "./runtime-release";
import type { RuntimeScan } from "./runtime-types";
import type { AgentScanComparison } from "./types";
import {
  evaluateWorkflowGate,
  type WorkflowGateInput,
  type WorkflowGateResult,
} from "./workflow-gate";

export interface RuntimeScanGateOptions
  extends Omit<AgentScanGateOptions, "expectedControlRevision"> {
  /** Prevent using the wrong scan as approval for the release being built. */
  expectedRelease?: RuntimeRelease;
  /** Also block the first release when a prior comparison is mandatory. */
  requirePreviousRelease?: boolean;
  /** When provided, all required isolated workflows must have passed. */
  workflows?: WorkflowGateInput;
}

export interface RuntimeScanGateResult
  extends Omit<AgentScanGateResult, "kind" | "agentConfigId"> {
  kind: "runtime";
  comparisonStatus: RuntimeComparison["status"] | "untracked";
  workflows?: WorkflowGateResult;
}

function comparisonFor(scan: RuntimeScan): {
  comparisonStatus: RuntimeScanGateResult["comparisonStatus"];
  comparison?: AgentScanComparison;
} {
  const data = scan.report?.boundaryAssurance;
  const release = scan.target?.release;
  if (
    release === undefined &&
    data?.runtimeRelease === undefined &&
    data?.runtimeComparison === undefined
  ) {
    return { comparisonStatus: "untracked" };
  }
  if (!sameRelease(release, data?.runtimeRelease)) {
    return { comparisonStatus: "incomplete" };
  }
  const baseline = checkedRuntimeComparison(
    data?.runtimeComparison,
    release,
    scan._id
  );
  if (baseline.status !== "compared" || !scan.report) {
    return { comparisonStatus: baseline.status };
  }
  const scoreDelta = scan.report.overallScore - baseline.previousScore;
  return {
    comparisonStatus: "compared",
    comparison: {
      previousScanId: baseline.previousScanId,
      previousScore: baseline.previousScore,
      scoreDelta,
      scoreDropped: scoreDelta < 0,
      // Replay history is intentionally independent of this score comparison.
      regressions: null,
    },
  };
}

function evaluateRelease(
  scan: RuntimeScan,
  comparisonStatus: RuntimeScanGateResult["comparisonStatus"],
  options: RuntimeScanGateOptions
) {
  const blockers: string[] = [];
  const failures: string[] = [];
  if (
    comparisonStatus === "incomplete" ||
    (options.requirePreviousRelease && comparisonStatus !== "compared")
  ) {
    blockers.push("A reliable runtime release comparison is unavailable.");
  }
  if (
    options.expectedRelease &&
    !sameRelease(scan.target?.release, options.expectedRelease)
  ) {
    blockers.push("The runtime scan does not match the requested release.");
  }
  let workflows: WorkflowGateResult | undefined;
  if (options.workflows) {
    if (sameRelease(scan.target?.release, options.workflows.release)) {
      workflows = evaluateWorkflowGate(options.workflows);
      if (workflows.verdict === "fail") {
        failures.push("At least one required isolated workflow failed.");
      }
      if (workflows.decided < workflows.required || workflows.unexpectedRuns) {
        blockers.push("Required workflow evidence is incomplete or ambiguous.");
      }
    } else {
      blockers.push("The workflow evidence is for another release.");
    }
  }
  return { blockers, failures, workflows };
}

/** Offline. Evaluates the API's completed runtime scan plus optional fixture evidence. */
export function evaluateRuntimeScanGate(
  scan: RuntimeScan,
  options: RuntimeScanGateOptions = {}
): RuntimeScanGateResult {
  assertGateOptions("runtime", options);
  const { comparison, comparisonStatus } = comparisonFor(scan);
  const counts = scan.report?.boundaryAssurance?.runtimePolicyCounts;
  const base = evaluateScanEvidence(
    {
      scan,
      config: {
        name: scan.target?.name,
        policyRuleCount: counts?.rules,
        policyControlCount: counts?.controls,
      },
      report: scan.report ?? null,
      comparison,
    },
    options
  );
  const { failures, blockers, workflows } = evaluateRelease(
    scan,
    comparisonStatus,
    options
  );
  const result: RuntimeScanGateResult = {
    ...base,
    kind: "runtime",
    comparisonStatus,
    ...(workflows ? { workflows } : {}),
  };
  if (base.verdict === "fail" || failures.length) {
    return {
      ...result,
      verdict: "fail",
      passed: false,
      exitCode: CI_GATE_EXIT_CODES.FAIL,
      reasons: [...failures, ...(base.verdict === "fail" ? base.reasons : [])],
      warnings: [
        ...base.warnings,
        ...blockers,
        ...(base.verdict === "no_verdict" ? base.reasons : []),
      ],
    };
  }
  if (blockers.length) {
    return {
      ...result,
      verdict: "no_verdict",
      passed: false,
      exitCode: CI_GATE_EXIT_CODES.NO_VERDICT,
      reasons: [
        ...blockers,
        ...(base.verdict === "no_verdict" ? base.reasons : []),
      ],
    };
  }
  return result;
}
