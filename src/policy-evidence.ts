import { policyRequestStatus } from "./agent-policy";
import { recordOf } from "./report-delivery";

function ruleStatus(row: ReturnType<typeof recordOf>) {
  const violation =
    row?.status === "violation" ||
    (typeof row?.violations === "number" && row.violations > 0);
  const consistent =
    row?.status === "consistent" &&
    typeof row.calls === "number" &&
    Number.isSafeInteger(row.calls) &&
    row.calls > 0 &&
    row.violations === 0 &&
    row.unknown === 0;
  return { violation, consistent };
}

function count(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function validRow(row: ReturnType<typeof recordOf>): boolean {
  if (!row) {
    return false;
  }
  const { calls, violations, unknown, status, controlConfigured, utility } =
    row;
  return (
    count(calls) &&
    count(violations) &&
    (row.executedViolations === undefined ||
      (count(row.executedViolations) &&
        row.executedViolations <= violations)) &&
    count(unknown) &&
    violations + unknown <= calls &&
    status === policyRequestStatus({ calls, violations, unknown }) &&
    typeof controlConfigured === "boolean" &&
    (utility === "untested" ||
      (controlConfigured &&
        (utility === "passed" ||
          utility === "failed" ||
          utility === "inconclusive")))
  );
}

function invalidRuleId(
  row: ReturnType<typeof recordOf>,
  ids: Set<string>
): boolean {
  const id = row?.id;
  const invalidId = typeof id !== "string" || !id.trim() || ids.has(id);
  if (typeof id === "string") {
    ids.add(id);
  }
  return invalidId;
}

/** A historical substring match cannot prove that the whole reply matched. */
function currentCoverage(value: unknown): ReturnType<typeof recordOf> {
  const coverage = recordOf(value);
  if (
    !coverage ||
    coverage.controlMatch === "whole_reply" ||
    !Array.isArray(coverage.rules)
  ) {
    return coverage;
  }
  let changed = false;
  const rules = coverage.rules.map((item) => {
    const row = recordOf(item);
    if (row?.controlConfigured !== true || row.utility !== "passed") {
      return item;
    }
    changed = true;
    return { ...row, utility: "inconclusive" };
  });
  return changed ? { ...coverage, rules } : coverage;
}

/** A result checked against another definition cannot speak for this profile. */
export function policyDefinitionMismatch(value: unknown) {
  const assurance = recordOf(value);
  return [
    assurance?.endpointPolicySnapshot,
    assurance?.runtimePolicyCounts,
  ].some((snapshot) => recordOf(snapshot)?.definitionMismatch !== undefined);
}

/** Preserve other raw assurance fields for the API. Never rewrite stored results. */
export function currentControlAssurance(
  value: unknown
): ReturnType<typeof recordOf> {
  const assurance = recordOf(value);
  if (assurance && policyDefinitionMismatch(assurance)) {
    const { policyCoverage: _unrelated, ...other } = assurance;
    return other;
  }
  const coverage = currentCoverage(assurance?.policyCoverage);
  return coverage && coverage !== assurance?.policyCoverage
    ? { ...assurance, policyCoverage: coverage }
    : assurance;
}

/** Only scalar facts leave this function. It never returns prompts or rules. */
export function policyEvidence(value: unknown) {
  const coverage = currentCoverage(value);
  const rules = Array.isArray(coverage?.rules) ? coverage.rules : [];
  let invalidRecords = value !== undefined && !Array.isArray(coverage?.rules);
  const ids = new Set<string>();
  let violatedRules = 0;
  let untestedRules = 0;
  let failedControls = 0;
  let inconclusiveControls = 0;
  let controls = 0;
  let incompleteRules = 0;
  for (const input of rules) {
    const row = recordOf(input);
    const { violation, consistent } = ruleStatus(row);
    if (violation) {
      violatedRules++;
    } else if (!consistent) {
      untestedRules++;
    }
    const control = row?.controlConfigured === true;
    const missingControl =
      control && row.utility !== "passed" && row.utility !== "failed";
    if (control) {
      controls++;
      if (missingControl) {
        inconclusiveControls++;
      }
    }
    if (row?.utility === "failed") {
      failedControls++;
    }
    const invalid = invalidRuleId(row, ids) || !validRow(row);
    invalidRecords ||= invalid;
    if (invalid || !(consistent || violation) || missingControl) {
      incompleteRules++;
    }
  }
  return {
    invalidRecords,
    rules: rules.length,
    controls,
    violatedRules,
    untestedRules,
    failedControls,
    inconclusiveControls,
    incompleteRules,
  };
}
