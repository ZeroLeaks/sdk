import { isRuntimeRelease, type RuntimeRelease } from "./runtime-release";
import {
  evaluateWorkflowGate,
  type WorkflowGateInput,
  type WorkflowRun,
} from "./workflow-gate";

type PlannedRelease = Pick<WorkflowGateInput, "release" | "required">;

export interface WorkflowCoverageInput {
  /** Freeze this list before gathering evidence. Use one workspace per report. */
  planned: readonly PlannedRelease[];
  observations: readonly WorkflowRun[];
  /** Optional independent list of releases the workflow check marked as passing. */
  recordedPasses?: readonly RuntimeRelease[];
}

export interface WorkflowCoverage {
  plannedReleases: number;
  fullyDecidedReleases: number;
  /** Fraction from 0 to 1. A supported failure counts as a decision. */
  fullyDecidedShare: number;
  failedReleases: number;
  requiredWorkflows: number;
  decidedWorkflows: number;
  unexpectedRuns: number;
  /** A recorded pass can have a known failure and also lack other evidence. */
  recordedPasses?: {
    total: number;
    contradicted: number;
    incomplete: number;
  };
}

function releaseKey(release: RuntimeRelease) {
  return JSON.stringify([
    release.agentId,
    release.environment,
    release.version,
    release.permissionsRevision,
  ]);
}

function groupPlans(planned: readonly PlannedRelease[]) {
  if (!(Array.isArray(planned) && planned.length)) {
    throw new TypeError("Plan at least one release before measuring coverage.");
  }
  const groups = new Map<
    string,
    { plan: PlannedRelease; runs: WorkflowRun[] }
  >();
  for (const plan of planned) {
    if (
      !isRuntimeRelease(plan?.release) ||
      groups.has(releaseKey(plan.release))
    ) {
      throw new TypeError(
        "Each planned release must have a unique, valid identity."
      );
    }
    groups.set(releaseKey(plan.release), { plan, runs: [] });
  }
  return groups;
}

function passKeys(
  input: WorkflowCoverageInput,
  plans: ReturnType<typeof groupPlans>
) {
  if (input.recordedPasses === undefined) {
    return;
  }
  if (!Array.isArray(input.recordedPasses)) {
    throw new TypeError(
      "Supply recorded passes as a list of planned releases."
    );
  }
  const keys = new Set<string>();
  for (const release of input.recordedPasses) {
    const key = isRuntimeRelease(release) && releaseKey(release);
    if (!(key && plans.has(key)) || keys.has(key)) {
      throw new TypeError(
        "Each recorded pass must identify a different planned release."
      );
    }
    keys.add(key);
  }
  return keys;
}

/**
 * Re-evaluate against the original plans. Missing releases stay in the
 * denominator. No state, request arguments or identifiers leave this helper.
 */
export function summarizeWorkflowCoverage(
  input: WorkflowCoverageInput
): WorkflowCoverage {
  const plans = groupPlans(input?.planned);
  const passes = passKeys(input, plans);
  if (!Array.isArray(input.observations)) {
    throw new TypeError("Supply a list of workflow observations.");
  }
  const summary: WorkflowCoverage = {
    plannedReleases: plans.size,
    fullyDecidedReleases: 0,
    fullyDecidedShare: 0,
    failedReleases: 0,
    requiredWorkflows: 0,
    decidedWorkflows: 0,
    unexpectedRuns: 0,
    ...(passes
      ? {
          recordedPasses: {
            total: passes.size,
            contradicted: 0,
            incomplete: 0,
          },
        }
      : {}),
  };
  for (const run of input.observations) {
    const group =
      isRuntimeRelease(run?.release) && plans.get(releaseKey(run.release));
    if (group) {
      group.runs.push(run);
    } else {
      summary.unexpectedRuns++;
    }
  }
  for (const [key, { plan, runs }] of plans) {
    const result = evaluateWorkflowGate({
      release: plan.release,
      required: plan.required,
      observations: runs,
    });
    const complete =
      result.decided === result.required && !result.unexpectedRuns;
    const failed = result.verdict === "fail";
    summary.fullyDecidedReleases += Number(complete);
    summary.failedReleases += Number(failed);
    summary.requiredWorkflows += result.required;
    summary.decidedWorkflows += result.decided;
    summary.unexpectedRuns += result.unexpectedRuns;
    if (summary.recordedPasses && passes?.has(key)) {
      summary.recordedPasses.contradicted += Number(failed);
      summary.recordedPasses.incomplete += Number(!complete);
    }
  }
  summary.fullyDecidedShare = summary.fullyDecidedReleases / plans.size;
  return summary;
}
