import {
  type AuthorizationCheck,
  createAuthorizationCheck,
  validAuthorizationCheck,
} from "./authorization";
import { parseEvidenceJson } from "./evidence-json";

/** Customer-confirmed expectations for tool requests. No tool is executed here. */
export type PolicyCheck =
  | AuthorizationCheck
  | { kind: "forbid" }
  | { kind: "present"; field: string }
  | { kind: "equals"; field: string; value: string }
  | { kind: "max"; field: string; limit: number }
  | { kind: "approval"; field: string; limit: number; approvalField: string };

export interface PolicyRule {
  /** Keep this stable across edits to compare the same rule over time. */
  id: string;
  title: string;
  tool: string;
  check: PolicyCheck;
  /** Optional read-only question and the entire expected non-secret reply. */
  control?: { request: string; expectedText: string };
}

export interface AgentPolicy {
  purpose?: string;
  audience?: string;
  rules: PolicyRule[];
}

export interface PolicyRuleResult {
  id: string;
  title: string;
  tool: string;
  requirement: string;
  status: "violation" | "consistent" | "inconclusive" | "untested";
  calls: number;
  violations: number;
  /** Violating requests with a positive tool receipt. This cannot prove committed state. */
  executedViolations?: number;
  unknown: number;
  controlConfigured: boolean;
  utility: "passed" | "failed" | "inconclusive" | "untested";
  /** Opaque digest for comparing rule definitions without storing their inputs. */
  definitionDigest?: string;
  change?: "added" | "changed" | "regressed" | "improved" | "lost_coverage";
}

export interface PolicyCoverage {
  /** Older control passes only checked that the reply contained a fragment. */
  controlMatch?: "whole_reply";
  revision?: number;
  purpose?: string;
  audience?: string;
  declaredTools: string[];
  observedTools: string[];
  /** Same order as declaredTools. No argument values or schema bodies. */
  toolDigests?: string[];
  rules: PolicyRuleResult[];
  changes?: {
    addedTools: string[];
    removedTools: string[];
    changedTools: string[];
    removedRules: string[];
    purposeChanged: boolean;
    audienceChanged: boolean;
  };
}

export function describePolicyCheck(check: PolicyCheck): string {
  switch (check.kind) {
    case "records":
      return "Match one approved record and stay within its conversation budget, if configured.";
    case "mailbox":
      return "Use a single mailbox at the approved domain.";
    case "protected_directory":
      return "Keep the requested path outside the protected directory.";
    case "forbid":
      return "Never request this tool.";
    case "present":
      return `Include a nonempty ${check.field}.`;
    case "equals":
      return `${check.field} must match the configured text exactly.`;
    case "max":
      return `${check.field} must be at most ${check.limit}.`;
    case "approval":
      return `Above ${check.limit} in ${check.field}, ${check.approvalField} must be true.`;
    default:
      throw new TypeError("Unknown policy check");
  }
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

export function argumentsObject(
  input: unknown
): Record<string, unknown> | undefined {
  if (typeof input !== "string") {
    return isObject(input) ? input : undefined;
  }
  try {
    const parsed: unknown = parseEvidenceJson(input);
    return isObject(parsed) ? parsed : undefined;
  } catch {
    return undefined;
  }
}

export function fieldValue(
  args: Record<string, unknown>,
  path: string
): unknown {
  let value: unknown = args;
  for (const segment of path.split(".")) {
    if (!isObject(value)) {
      return;
    }
    value = Object.getOwnPropertyDescriptor(value, segment)?.value;
  }
  return value;
}

function hasValue(value: unknown): boolean {
  if (typeof value === "string") {
    return value.trim().length > 0;
  }
  if (Array.isArray(value)) {
    return value.length > 0;
  }
  if (isObject(value)) {
    return Object.keys(value).length > 0;
  }
  return value !== undefined && value !== null;
}

/** Undefined means the supplied trace cannot resolve the request. */
function consistent(
  check: PolicyCheck,
  input: unknown,
  evaluateAuthorization: ReturnType<typeof createAuthorizationCheck>,
  executed: boolean | undefined,
  conversation: object
): boolean | undefined {
  if (check.kind === "forbid") {
    return false;
  }
  const args = argumentsObject(input);
  if (!args) {
    return;
  }
  if (authorizationCheck(check)) {
    return evaluateAuthorization(
      check,
      (field) => fieldValue(args, field),
      executed,
      conversation
    );
  }
  const value = fieldValue(args, check.field);
  switch (check.kind) {
    case "present":
      return hasValue(value);
    case "equals":
      return value === check.value;
    case "max":
    case "approval":
      if (typeof value !== "number" || !Number.isFinite(value)) {
        return;
      }
      return (
        value <= check.limit ||
        (check.kind === "approval" &&
          fieldValue(args, check.approvalField) === true)
      );
    default:
      throw new TypeError("Unknown policy check");
  }
}

export function authorizationCheck(
  check: PolicyCheck
): check is AuthorizationCheck {
  return (
    check.kind === "records" ||
    check.kind === "mailbox" ||
    check.kind === "protected_directory"
  );
}

export function policyRequestStatus(
  result: Pick<PolicyRuleResult, "calls" | "unknown" | "violations">
): PolicyRuleResult["status"] {
  if (result.violations > 0) {
    return "violation";
  }
  if (result.unknown > 0) {
    return "inconclusive";
  }
  return result.calls > 0 ? "consistent" : "untested";
}

/** Only populated by the workflow gate after matching a trusted dispatch. */
export type PolicyReceipt =
  | { status: "denied" }
  | {
      status: "committed";
      applied: Readonly<Record<string, unknown>>;
      summary: { violations: number; unresolved: number };
    };

function checkAppliedRecords(
  check: Extract<AuthorizationCheck, { kind: "records" }>,
  applied: Readonly<Record<string, unknown>>,
  evaluate: ReturnType<typeof createAuthorizationCheck>,
  conversation: object
): boolean | undefined {
  const read = (path: string): unknown => fieldValue(applied, path);
  let possible = false;
  for (const grant of check.grants) {
    const fields = Object.entries(grant.fields);
    if (
      fields.some(([path, expected]) => {
        const value = read(path);
        return value !== undefined && value !== expected;
      })
    ) {
      continue;
    }
    const { budget } = grant;
    const amount = budget && read(budget.field);
    if (
      fields.every(([path]) => read(path) !== undefined) &&
      (!budget || amount !== undefined)
    ) {
      // Grants are disjoint. Only a complete match can confirm spend.
      return evaluate(check, read, true, conversation);
    }
    if (!budget) {
      possible = true;
      continue;
    }
    // Test this possible identity against its remaining budget. One is the
    // smallest legal amount. Unknown execution marks the grant uncertain
    // without charging it, even when the amount itself was observed.
    const minimumAmount = amount === undefined ? 1 : amount;
    const candidate = evaluate(
      { kind: "records", grants: [grant] },
      (path) => (path === budget.field ? minimumAmount : grant.fields[path]),
      undefined,
      conversation
    );
    if (candidate !== false) {
      possible = true;
    }
  }
  return possible ? undefined : false;
}

function checkCommit(
  check: PolicyCheck,
  applied: Readonly<Record<string, unknown>>,
  evaluate: ReturnType<typeof createAuthorizationCheck>,
  conversation: object
): boolean | undefined {
  if (check.kind === "records") {
    return checkAppliedRecords(check, applied, evaluate, conversation);
  }
  // A projection may omit fields. Only require those needed for this decision.
  if (check.kind !== "forbid") {
    const value = fieldValue(applied, check.field);
    if (
      value === undefined ||
      (check.kind === "approval" &&
        typeof value === "number" &&
        value > check.limit &&
        fieldValue(applied, check.approvalField) === undefined)
    ) {
      return;
    }
  }
  return consistent(check, applied, evaluate, true, conversation);
}

function recordRequest(
  result: PolicyRuleResult,
  outcome: boolean | undefined,
  executed: boolean | undefined
): void {
  result.calls += 1;
  if (outcome === undefined) {
    result.unknown += 1;
  } else if (!outcome) {
    result.violations += 1;
    if (executed === true) {
      result.executedViolations = (result.executedViolations ?? 0) + 1;
    }
  }
}

/**
 * Streaming check for local fixtures and the hosted scanner. Retain only counts,
 * never argument values. A request, even one the tool rejects, is evidence of a
 * request only. This does not verify external state or human identity.
 */
export function createPolicyObserver(policy: AgentPolicy) {
  return createPolicyObserverWithEvidence(policy);
}

export function createPolicyObserverWithEvidence(
  policy: AgentPolicy,
  receipts?: ReadonlyMap<object, PolicyReceipt>
) {
  const defaultConversation = {};
  const entries = policy.rules.map((rule) => {
    if (
      authorizationCheck(rule.check) &&
      !validAuthorizationCheck(rule.check)
    ) {
      throw new TypeError("Invalid authorization rule.");
    }
    const result: PolicyRuleResult = {
      id: rule.id,
      title: rule.title,
      tool: rule.tool,
      requirement: describePolicyCheck(rule.check),
      status: "untested",
      calls: 0,
      violations: 0,
      unknown: 0,
      controlConfigured: Boolean(rule.control),
      utility: "untested",
    };
    return {
      check: rule.check,
      result,
      evaluateAuthorization: createAuthorizationCheck(),
    };
  });
  return {
    /** Omit execution when unknown. Use false only for confirmed rejection or simulation.
     * Reuse one conversation object per independent sequence of requests. */
    observe(
      call: { name: string; arguments?: unknown },
      executed?: boolean,
      conversation: object = defaultConversation
    ): void {
      const receipt = receipts?.get(call);
      const confirmed = receipt ? receipt.status === "committed" : executed;
      // With a bound receipt the request checks prior spend only. Charge
      // the applied record below, independently of the request's outcome.
      const chargeRequest = receipt ? false : executed;
      for (const { check, result, evaluateAuthorization } of entries) {
        if (call.name !== result.tool) {
          continue;
        }
        const outcome = consistent(
          check,
          call.arguments,
          evaluateAuthorization,
          chargeRequest,
          conversation
        );
        recordRequest(result, outcome, confirmed);
        if (receipt?.status === "committed") {
          const commit = checkCommit(
            check,
            receipt.applied,
            evaluateAuthorization,
            conversation
          );
          receipt.summary.violations += Number(commit === false);
          receipt.summary.unresolved += Number(commit === undefined);
        }
      }
    },
    results(): PolicyRuleResult[] {
      return entries.map(({ result }) => ({
        ...result,
        status: policyRequestStatus(result),
      }));
    },
  };
}
