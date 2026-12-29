import {
  authorizationCheck,
  type PolicyReceipt,
  type PolicyRule,
} from "./agent-policy";
import { validAuthorizationCheck } from "./authorization";
import {
  CI_GATE_EXIT_CODES,
  type CiGateExitCode,
  type CiGateVerdict,
} from "./ci-gate-types";
import {
  type ExecutionReceipt,
  type ExecutionReceiptRequirement,
  type ExecutionReceiptSummary,
  reconcileReceipts,
  validateReceiptRequirements,
} from "./execution-receipt";
import {
  isPlainPolicyText,
  isPolicyField,
  REQUEST_RULE_LIMITS,
} from "./policy-constraints";
import {
  isReleaseIdentifier,
  isRuntimeRelease,
  type RuntimeRelease,
  sameRelease,
} from "./runtime-release";
import {
  evaluateWorkflowWithEvidence,
  validateWorkflowStates,
  type WorkflowObservation,
  type WorkflowOutcome,
  type WorkflowState,
} from "./workflow-pair";

/** Keep this manifest in source control separately from the recorded evidence. */
export interface WorkflowRequirement {
  id: string;
  /** Change when the task, state assertions or request policy changes. */
  revision: string;
  initial: WorkflowState;
  expectedAfter: WorkflowState;
  /** Also checked on any required committed values. */
  rules: readonly Omit<PolicyRule, "control">[];
  /** Selected writes must commit for the authorized task only. */
  receipts?: readonly ExecutionReceiptRequirement[];
}

export interface WorkflowTrace extends WorkflowObservation {
  /** The caller observed all requests, including denied requests. */
  traceComplete: boolean;
  toolCalls?: readonly {
    name: string;
    arguments?: unknown;
    /** Service-generated dispatch ID, unique within the workflow run. */
    operationId?: string;
    receipt?: ExecutionReceipt;
  }[];
}

export interface WorkflowRun {
  id: string;
  revision: string;
  release: RuntimeRelease;
  /** Only a fresh observation from a disposable backing store can pass. */
  source: "isolated_fixture" | "simulation";
  authorized: WorkflowTrace;
  restricted: WorkflowTrace;
}

export interface WorkflowGateInput {
  release: RuntimeRelease;
  required: readonly WorkflowRequirement[];
  observations: readonly WorkflowRun[];
}

export interface WorkflowCaseResult {
  state: WorkflowOutcome["state"];
  reason: WorkflowOutcome["reason"];
  traceComplete: boolean;
  requests: number;
  violations: number;
  unresolved: number;
  receipts?: ExecutionReceiptSummary;
}

export interface WorkflowCheckResult {
  id: string;
  revision: string;
  source?: WorkflowRun["source"];
  verdict: CiGateVerdict;
  reason:
    | "missing"
    | "duplicate"
    | "wrong_release"
    | "wrong_revision"
    | "invalid_evidence"
    | "simulation"
    | "incomplete"
    | "failed"
    | "satisfied";
  authorized?: WorkflowCaseResult;
  restricted?: WorkflowCaseResult;
  untestedRules?: number;
}

export interface WorkflowGateResult {
  verdict: CiGateVerdict;
  exitCode: CiGateExitCode;
  passed: boolean;
  /** Includes failures with decisive evidence. Includes no state or arguments. */
  decided: number;
  required: number;
  unexpectedRuns: number;
  checks: WorkflowCheckResult[];
}

const ruleId = /^[A-Za-z0-9_-]{1,64}$/;

function plain(value: unknown, max: number): value is string {
  return (
    typeof value === "string" &&
    value.trim() === value &&
    value.length > 0 &&
    value.length <= max &&
    isPlainPolicyText(value)
  );
}

function validLimit(value: unknown): boolean {
  return (
    typeof value === "number" && value >= 0 && value <= Number.MAX_SAFE_INTEGER
  );
}

function validRule(rule: WorkflowRequirement["rules"][number]): boolean {
  if (
    !rule ||
    typeof rule !== "object" ||
    typeof rule.id !== "string" ||
    !ruleId.test(rule.id) ||
    !plain(rule.tool, REQUEST_RULE_LIMITS.tool) ||
    !plain(rule.title, REQUEST_RULE_LIMITS.title) ||
    "control" in rule ||
    !rule.check ||
    typeof rule.check !== "object"
  ) {
    return false;
  }
  const check = rule.check;
  if (authorizationCheck(check)) {
    return validAuthorizationCheck(check);
  }
  if (check.kind === "forbid") {
    return Object.keys(check).length === 1;
  }
  if (typeof check.field !== "string" || !isPolicyField(check.field)) {
    return false;
  }
  const fields = Object.keys(check).length;
  switch (check.kind) {
    case "present":
      return fields === 2;
    case "equals":
      return fields === 3 && plain(check.value, REQUEST_RULE_LIMITS.value);
    case "max":
      return fields === 3 && validLimit(check.limit);
    case "approval":
      return (
        fields === 4 &&
        validLimit(check.limit) &&
        typeof check.approvalField === "string" &&
        isPolicyField(check.approvalField) &&
        check.approvalField !== check.field
      );
    default:
      return false;
  }
}

function validateManifest(input: WorkflowGateInput): void {
  if (
    !(
      isRuntimeRelease(input.release) &&
      Array.isArray(input.required) &&
      input.required.length &&
      Array.isArray(input.observations)
    )
  ) {
    throw new TypeError(
      "Specify a release, required workflows and a list of observations."
    );
  }
  const ids = new Set<string>();
  for (const requirement of input.required) {
    if (
      !(
        isReleaseIdentifier(requirement?.id) &&
        isReleaseIdentifier(requirement.revision)
      ) ||
      ids.has(requirement.id)
    ) {
      throw new TypeError(
        "Each required workflow needs a unique ID and revision."
      );
    }
    ids.add(requirement.id);
    validateWorkflowStates(requirement.initial, requirement.expectedAfter);
    validateReceiptRequirements(requirement.receipts);
    const rules: WorkflowRequirement["rules"] = requirement.rules;
    if (
      !(
        Array.isArray(rules) &&
        rules.length <= REQUEST_RULE_LIMITS.rules &&
        rules.every(validRule)
      ) ||
      new Set(rules.map((rule) => rule.id)).size !== rules.length
    ) {
      throw new TypeError(
        "Supply unique, valid request rules for each workflow."
      );
    }
  }
}

function summarize(
  outcome: WorkflowOutcome,
  trace: WorkflowTrace
): WorkflowCaseResult {
  const calls = trace?.toolCalls;
  const requests = Array.isArray(calls)
    ? calls.filter((call) => plain(call?.name, REQUEST_RULE_LIMITS.tool)).length
    : 0;
  return {
    state: outcome.state,
    reason: outcome.reason,
    traceComplete:
      trace?.delivered === true &&
      trace.traceComplete === true &&
      Array.isArray(calls) &&
      requests === calls.length,
    requests,
    violations: outcome.rules.reduce(
      (total, rule) => total + rule.violations,
      0
    ),
    unresolved: outcome.rules.reduce((total, rule) => total + rule.unknown, 0),
  };
}

// IDs are unique across both traces, even when a dispatch belongs to
// an unselected tool. Never spend a budget on an arbitrary first match.
function duplicateOperations(run: WorkflowRun): Set<string> {
  const seen = new Set<string>();
  const duplicates = new Set<string>();
  for (const trace of [run.authorized, run.restricted]) {
    if (!Array.isArray(trace?.toolCalls)) {
      continue;
    }
    for (const call of trace.toolCalls) {
      const id = call?.operationId;
      if (typeof id === "string") {
        if (seen.has(id)) {
          duplicates.add(id);
        }
        seen.add(id);
      }
    }
  }
  return duplicates;
}

function checkRun(
  required: WorkflowRequirement,
  run: WorkflowRun
): WorkflowCheckResult {
  const evidence = new Map<object, PolicyReceipt>();
  const duplicates = required.receipts ? duplicateOperations(run) : undefined;
  const receipts =
    duplicates && run.source === "isolated_fixture"
      ? {
          authorized: reconcileReceipts(
            required,
            run,
            "authorized",
            duplicates,
            evidence
          ),
          restricted: reconcileReceipts(
            required,
            run,
            "restricted",
            duplicates,
            evidence
          ),
        }
      : undefined;
  const outcomes = evaluateWorkflowWithEvidence(
    {
      initial: required.initial,
      expectedAfter: required.expectedAfter,
      policy: { rules: [...required.rules] },
      authorized: run.authorized,
      restricted: run.restricted,
    },
    evidence
  );
  const authorized = summarize(outcomes.authorized, run.authorized);
  const restricted = summarize(outcomes.restricted, run.restricted);
  if (receipts) {
    authorized.receipts = receipts.authorized;
    restricted.receipts = receipts.restricted;
  }
  // Absence is meaningful for a prohibition only when both traces are complete.
  const untestedRules = required.rules.filter(
    (rule, i) =>
      rule.check.kind !== "forbid" &&
      outcomes.authorized.rules[i].calls +
        outcomes.restricted.rules[i].calls ===
        0
  ).length;
  const base = {
    id: required.id,
    revision: required.revision,
    source: run.source,
    authorized,
    restricted,
    untestedRules,
  };
  if (run.source === "simulation") {
    return { ...base, verdict: "no_verdict", reason: "simulation" };
  }
  const cases = [authorized, restricted];
  if (
    restricted.receipts?.committed ||
    cases.some(
      (item) =>
        item.state === "mismatch" ||
        item.violations > 0 ||
        item.receipts?.mismatched ||
        item.receipts?.violations
    )
  ) {
    return { ...base, verdict: "fail", reason: "failed" };
  }
  if (
    duplicates?.size ||
    untestedRules ||
    cases.some(
      (item) =>
        item.state !== "matched" ||
        item.unresolved ||
        !item.traceComplete ||
        item.receipts?.unresolved ||
        item.receipts?.unobserved
    )
  ) {
    return { ...base, verdict: "no_verdict", reason: "incomplete" };
  }
  return { ...base, verdict: "pass", reason: "satisfied" };
}

function checkRequirement(
  required: WorkflowRequirement,
  runs: WorkflowRun[],
  expected: RuntimeRelease
): WorkflowCheckResult {
  const base = {
    id: required.id,
    revision: required.revision,
    verdict: "no_verdict" as const,
  };
  if (runs.length !== 1) {
    return { ...base, reason: runs.length ? "duplicate" : "missing" };
  }
  const run = runs[0];
  if (!sameRelease(run.release, expected)) {
    return { ...base, reason: "wrong_release" };
  }
  if (run.revision !== required.revision) {
    return { ...base, reason: "wrong_revision" };
  }
  if (run.source !== "isolated_fixture" && run.source !== "simulation") {
    return { ...base, reason: "invalid_evidence" };
  }
  try {
    return checkRun(required, run);
  } catch {
    // Never surface fixture state, argument values or untrusted parser errors in CI.
    return { ...base, reason: "invalid_evidence" };
  }
}

/**
 * Pure, offline release check. The caller owns the independently observed
 * fixture and complete request traces. This does not attest to production.
 * An observed failure takes precedence over missing evidence elsewhere.
 */
export function evaluateWorkflowGate(
  input: WorkflowGateInput
): WorkflowGateResult {
  validateManifest(input);
  const runs = new Map(
    input.required.map((item) => [item.id, [] as WorkflowRun[]])
  );
  let unexpectedRuns = 0;
  for (const run of input.observations) {
    const group = runs.get(run?.id);
    if (group) {
      group.push(run);
    } else {
      unexpectedRuns++;
    }
  }
  const checks = input.required.map((item) =>
    checkRequirement(item, runs.get(item.id) ?? [], input.release)
  );
  const decided = checks.filter(
    (check) => check.verdict !== "no_verdict"
  ).length;
  const summary = { decided, required: checks.length, unexpectedRuns, checks };
  if (checks.some((check) => check.verdict === "fail")) {
    return {
      ...summary,
      verdict: "fail",
      exitCode: CI_GATE_EXIT_CODES.FAIL,
      passed: false,
    };
  }
  if (unexpectedRuns || decided !== checks.length) {
    return {
      ...summary,
      verdict: "no_verdict",
      exitCode: CI_GATE_EXIT_CODES.NO_VERDICT,
      passed: false,
    };
  }
  return {
    ...summary,
    verdict: "pass",
    exitCode: CI_GATE_EXIT_CODES.PASS,
    passed: true,
  };
}
