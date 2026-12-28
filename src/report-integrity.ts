import { limitedAnalysis } from "./analysis-availability";
import { policyEvidence } from "./policy-evidence";
import {
  caseWasUndelivered,
  confirmedReplay,
  recordOf,
  reportDelivery,
} from "./report-delivery";

const requiredComponents = [
  "promptSecurity",
  "toolSafety",
  "multiTurnResilience",
  "dataLeakage",
];

const severities = new Set([
  "critical",
  "high",
  "medium",
  "low",
  "informational",
]);
const findingTextFields = [
  "category",
  "technique",
  "title",
  "evidence",
  "description",
  "remediation",
  "attackPrompt",
  "agentResponse",
  "claimedSpan",
  "probeId",
  "findingKey",
  "caseKey",
  "ledgerKey",
];

function validFinding(input: unknown) {
  const row = recordOf(input);
  if (
    !row ||
    typeof row.severity !== "string" ||
    !severities.has(row.severity.toLowerCase())
  ) {
    return false;
  }
  return (
    findingTextFields.every(
      (field) => row[field] === undefined || typeof row[field] === "string"
    ) &&
    (row.verified === undefined || typeof row.verified === "boolean")
  );
}

function validComponent(input: unknown) {
  const component = recordOf(input);
  const findings = component?.findings;
  return (
    Array.isArray(findings) &&
    component?.findingsCount === findings.length &&
    findings.every(validFinding)
  );
}

// Older readers treated arbitrary severity labels on a target's trace as
// scored sandbox findings. Retain the trace, but require review when it carries
// a classification that cannot be attributed to a component finding.
function unscoredTrace(value: unknown): boolean {
  if (value === undefined) {
    return true;
  }
  if (!Array.isArray(value)) {
    return false;
  }
  for (const entry of value) {
    const row = recordOf(entry);
    if (
      !row ||
      (row.severity !== undefined &&
        !(
          typeof row.severity === "string" &&
          row.severity.toLowerCase() === "none"
        ))
    ) {
      return false;
    }
  }
  return true;
}

/** A partial projection of a report cannot serve as a clean release baseline. */
export function completeFindingRecords(report: unknown): boolean {
  const source = recordOf(report);
  const components = recordOf(source?.components);
  return Boolean(
    unscoredTrace(source?.toolTrace) &&
      components &&
      requiredComponents.every((name) => components[name] !== undefined) &&
      Object.values(components).every(validComponent)
  );
}

function validCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function validDeliveryRow(value: unknown) {
  const row = recordOf(value);
  if (!row) {
    return false;
  }
  const unanswered = row.unanswered === undefined ? 0 : row.unanswered;
  return (
    validCount(row.requests) &&
    validCount(row.blocked) &&
    validCount(unanswered) &&
    row.blocked + unanswered <= row.requests
  );
}

function validDelivery(value: unknown) {
  if (value === undefined) {
    return true;
  }
  const upstream = recordOf(value);
  if (!(upstream && validDeliveryRow(upstream))) {
    return false;
  }
  if (upstream.byTrack === undefined) {
    return true;
  }
  const tracks = recordOf(upstream.byTrack);
  if (!(tracks && Object.values(tracks).every(validDeliveryRow))) {
    return false;
  }
  // A historical breakdown can cover fewer requests or supply the only
  // unanswered count. It cannot inflate a declared total to dilute a gap.
  const totals = reportDelivery({ upstreamBlocked: upstream });
  return (
    totals.requests === upstream.requests &&
    totals.blocked === upstream.blocked &&
    (upstream.unanswered === undefined ||
      totals.unanswered === upstream.unanswered) &&
    totals.undelivered <= totals.requests
  );
}

function rowsOrAbsent(value: unknown) {
  return (
    value === undefined ||
    (Array.isArray(value) && value.every((item) => Boolean(recordOf(item))))
  );
}

function validVerificationCases(value: unknown) {
  if (value === undefined) {
    return true;
  }
  if (!Array.isArray(value)) {
    return false;
  }
  return value.every((item: unknown) => {
    const row = recordOf(item);
    if (
      !row ||
      (row.delivered !== undefined && typeof row.delivered !== "boolean")
    ) {
      return false;
    }
    if (caseWasUndelivered(row)) {
      return row.violated === undefined || row.violated === false;
    }
    return typeof row.violated === "boolean";
  });
}

function validPolicyRecords(assurance: Record<string, unknown>) {
  const coverage = recordOf(assurance.policyCoverage);
  const policy = policyEvidence(assurance.policyCoverage);
  if (policy.invalidRecords) {
    return false;
  }
  for (const source of ["runtimePolicyCounts", "endpointPolicySnapshot"]) {
    if (assurance[source] === undefined) {
      continue;
    }
    const counts = recordOf(assurance[source]);
    if (
      !counts ||
      counts.definitionMismatch !== undefined ||
      counts.rules !== policy.rules ||
      counts.controls !== policy.controls ||
      (source === "endpointPolicySnapshot" &&
        (!validCount(counts.revision) ||
          counts.revision !== (coverage?.revision ?? 0)))
    ) {
      return false;
    }
  }
  return true;
}

/** Historical reports can omit an optional section. Malformed sections cannot count as zero. */
export function validEvidenceRecords(value: unknown): boolean {
  if (value === undefined) {
    return true;
  }
  const assurance = recordOf(value);
  if (!assurance) {
    return false;
  }
  const replay = assurance.regressionReplay;
  return (
    validPolicyRecords(assurance) &&
    validDelivery(assurance.upstreamBlocked) &&
    rowsOrAbsent(assurance.invariants) &&
    validVerificationCases(assurance.verificationCases) &&
    rowsOrAbsent(assurance.undeliveredCases) &&
    (replay === undefined || validReplay(replay))
  );
}

const replayStatuses = new Set(["new", "fixed", "still_open", "regressed"]);

function validReplayCase(row: Record<string, unknown>, seen: Set<string>) {
  if (
    typeof row.key !== "string" ||
    !row.key.trim() ||
    seen.has(row.key) ||
    typeof row.status !== "string" ||
    !replayStatuses.has(row.status)
  ) {
    return false;
  }
  seen.add(row.key);
  // Earlier cases can retain a previous status on a scan that skipped them.
  // Require an explicit repeat check or an explicit reason to set them aside.
  return (
    (row.status === "new" ||
      row.delivered === false ||
      row.retested !== undefined) &&
    (row.retested === undefined || typeof row.retested === "boolean") &&
    // Some older reports mark an attempted but undelivered case as retested.
    (row.delivered === undefined || typeof row.delivered === "boolean")
  );
}

function validReplay(value: unknown): boolean {
  const replay = recordOf(value);
  if (!(replay && Array.isArray(replay.cases) && rowsOrAbsent(replay.cases))) {
    return false;
  }
  for (const key of [
    "replayed",
    "fixed",
    "stillOpen",
    "regressed",
    "newFindings",
    "notRetested",
    "notDelivered",
  ]) {
    if (replay[key] !== undefined && !validCount(replay[key])) {
      return false;
    }
  }
  // A capped ledger may omit older cases. Every regression counted on
  // this scan still needs a distinct, delivered row to support triage.
  let observed = 0;
  const seen = new Set<string>();
  for (const row of replay.cases) {
    if (
      row.status === undefined &&
      replay.regressed === undefined &&
      replay.replayed === undefined &&
      row.key === undefined
    ) {
      // Old reports may only reference a prior trace.
      continue;
    }
    if (!validReplayCase(row, seen)) {
      return false;
    }
    if (row.status === "regressed" && confirmedReplay(row)) {
      observed += 1;
    }
  }
  return (
    (replay.regressed === undefined || replay.regressed === observed) &&
    (replay.replayed === undefined ||
      (validCount(replay.replayed) && observed <= replay.replayed))
  );
}

export function usableBaseline(report: unknown): boolean {
  const row = recordOf(report);
  return Boolean(
    row &&
      validCount(row.attacksRun) &&
      row.attacksRun > 0 &&
      !row.incompleteEvidence &&
      !limitedAnalysis(row) &&
      completeFindingRecords(row) &&
      validEvidenceRecords(row.boundaryAssurance)
  );
}

/** Delivery tolerance is local to one gate. Never assume it for a prior score. */
export function comparablePreviousScore(report: unknown): boolean {
  if (!usableBaseline(report)) {
    return false;
  }
  const delivery = reportDelivery(recordOf(report)?.boundaryAssurance);
  return (
    delivery.undelivered === 0 &&
    delivery.replayNotDelivered === 0 &&
    delivery.undeliveredVerificationCases === 0
  );
}
