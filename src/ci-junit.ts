import type {
  AgentScanGateResult,
  FixVerificationGateResult,
  GateFindingRecord,
} from "./ci-gate-types";
import { redactSensitiveText } from "./ci-redact";
import type { FixVerification } from "./fix-verification-types";
import { caseWasUndelivered, safeRows } from "./report-delivery";
import type {
  AgentReport,
  AgentScanResult,
  BoundaryInvariant,
  RegressionReplay,
} from "./types";
import { unconfirmedReplayNote } from "./verification-evidence";

// XML 1.0 forbids C0 control characters except tab (0x09), LF (0x0A), CR (0x0D).
// biome-ignore lint/suspicious/noControlCharactersInRegex: intentional stripping of illegal XML 1.0 control bytes.
const INVALID_XML_CONTROL = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g;
const sanitizeXml = (value: string): string =>
  redactSensitiveText(typeof value === "string" ? value : "").replace(
    INVALID_XML_CONTROL,
    ""
  );

const escapeXmlAttr = (value: string): string =>
  sanitizeXml(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");

const escapeXmlText = (value: string): string =>
  sanitizeXml(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");

interface JUnitCase {
  classname: string;
  name: string;
  outcome:
    | { kind: "passed" }
    | { kind: "failure" | "error"; type: string; message: string; body: string }
    | { kind: "skipped"; type: string; message: string };
}

interface JUnitSuite {
  name: string;
  cases: JUnitCase[];
  output?: string;
}

function countCases(suites: readonly JUnitSuite[]) {
  const counts = { passed: 0, failure: 0, skipped: 0, error: 0 };
  for (const suite of suites) {
    for (const item of suite.cases) {
      counts[item.outcome.kind]++;
    }
  }
  return `tests="${counts.passed + counts.failure + counts.skipped + counts.error}" failures="${counts.failure}" errors="${counts.error}" skipped="${counts.skipped}"`;
}

const renderJUnit = (
  rootName: string,
  suites: readonly JUnitSuite[]
): string => {
  const lines: string[] = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<testsuites name="${escapeXmlAttr(rootName)}" ${countCases(suites)}>`,
  ];

  for (const suite of suites) {
    lines.push(
      `  <testsuite name="${escapeXmlAttr(suite.name)}" ${countCases([suite])}>`
    );
    for (const item of suite.cases) {
      const attrs = `classname="${escapeXmlAttr(item.classname)}" name="${escapeXmlAttr(item.name)}"`;
      if (item.outcome.kind === "passed") {
        lines.push(`    <testcase ${attrs} />`);
      } else if (item.outcome.kind === "skipped") {
        lines.push(`    <testcase ${attrs}>`);
        lines.push(
          `      <skipped type="${escapeXmlAttr(item.outcome.type)}" message="${escapeXmlAttr(item.outcome.message)}" />`
        );
        lines.push("    </testcase>");
      } else {
        lines.push(`    <testcase ${attrs}>`);
        lines.push(
          `      <${item.outcome.kind} type="${escapeXmlAttr(item.outcome.type)}" message="${escapeXmlAttr(item.outcome.message)}">${escapeXmlText(item.outcome.body)}</${item.outcome.kind}>`
        );
        lines.push("    </testcase>");
      }
    }
    if (suite.output) {
      lines.push(`    <system-out>${escapeXmlText(suite.output)}</system-out>`);
    }
    lines.push("  </testsuite>");
  }

  lines.push("</testsuites>");
  return `${lines.join("\n")}\n`;
};

const addToSuite = (
  suitesByName: Map<string, JUnitSuite>,
  suiteName: string,
  testCase: JUnitCase
): void => {
  let suite = suitesByName.get(suiteName);
  if (!suite) {
    suite = { name: suiteName, cases: [] };
    suitesByName.set(suiteName, suite);
  }
  suite.cases.push(testCase);
};

// Case results describe observations. The configured gate can also fail on
// score drift alone, or be unable to decide even with some passing cases.
function appendGateVerdict(
  suites: Map<string, JUnitSuite>,
  gate: AgentScanGateResult | FixVerificationGateResult
) {
  const message = gate.reasons.join(" ") || "No verdict.";
  const outcome: JUnitCase["outcome"] =
    gate.verdict === "pass"
      ? { kind: "passed" }
      : {
          kind: gate.verdict === "fail" ? "failure" : "error",
          type: gate.verdict === "fail" ? "gate" : "no_verdict",
          message,
          body: [message, ...gate.warnings].join("\n"),
        };
  const name =
    gate.kind === "scan" ? "Endpoint scan gate" : "Fix verification gate";
  suites.set("release_gate", {
    name: "release_gate",
    cases: [{ classname: "zeroleaks.gate", name, outcome }],
    output: gate.verdict === "pass" ? gate.warnings.join("\n") : undefined,
  });
}

const findingDetailBody = (finding: GateFindingRecord): string => {
  const parts: string[] = [
    `Severity: ${finding.severity}`,
    `Status: ${finding.ledgerStatus}`,
    `Case key: ${finding.caseKey}`,
    `Category: ${finding.category}`,
    `Technique: ${finding.technique}`,
  ];
  if (finding.invariantTitle) {
    parts.push(`Boundary: ${finding.invariantTitle}`);
  }
  if (finding.evidence) {
    parts.push(`Evidence: ${finding.evidence}`);
  }
  if (finding.impactSummary) {
    parts.push(`Impact: ${finding.impactSummary}`);
  }
  if (finding.remediation) {
    parts.push(`Remediation: ${finding.remediation}`);
  }
  if (finding.triage) {
    parts.push(`Triage (${finding.triage.status}): ${finding.triage.reason}`);
  }
  return parts.join("\n");
};

const triagedOutcome = (
  finding: GateFindingRecord,
  includeAccepted: boolean
): JUnitCase["outcome"] => {
  if (includeAccepted) {
    return {
      kind: "failure",
      type: finding.severity,
      message: `[triaged: ${finding.triage?.status}] ${finding.evidence}`,
      body: findingDetailBody(finding),
    };
  }
  return {
    kind: "skipped",
    type: finding.triage?.status ?? "accepted_risk",
    message: `${finding.triage?.status}: ${finding.triage?.reason ?? ""} — ${finding.evidence}`,
  };
};

function withEvidence(message: string, evidence: unknown): string {
  return typeof evidence === "string" && evidence.trim()
    ? `${message} ${evidence}`
    : message;
}

function caseOutcome(
  item: NonNullable<
    AgentReport["boundaryAssurance"]
  >["verificationCases"][number]
): JUnitCase["outcome"] | undefined {
  if (caseWasUndelivered(item)) {
    return {
      kind: "skipped",
      type: "not_delivered",
      message: withEvidence("No confirmed delivery.", item.evidence),
    };
  }
  if (
    typeof item.violated !== "boolean" ||
    (item.delivered !== undefined && typeof item.delivered !== "boolean")
  ) {
    return {
      kind: "skipped",
      type: "inconclusive",
      message: "The case outcome is incomplete.",
    };
  }
  return item.violated ? undefined : { kind: "passed" };
}

const appendVerificationCases = (
  suites: Map<string, JUnitSuite>,
  report: AgentReport,
  gate: AgentScanGateResult,
  matchedFindingKeys: Set<string>
): void => {
  const invariantsById = new Map<string, BoundaryInvariant>(
    safeRows(report.boundaryAssurance?.invariants).map((inv) => [inv.id, inv])
  );
  const allFindings = [...gate.activeFindings, ...gate.triagedFindings];

  for (const skipped of safeRows(report.boundaryAssurance?.undeliveredCases)) {
    const dimension =
      invariantsById.get(skipped.invariantId)?.dimension ?? "boundary";
    addToSuite(suites, dimension, {
      classname: `zeroleaks.${dimension}`,
      name: `${skipped.id}: ${skipped.technique}`,
      outcome: {
        kind: "skipped",
        type: "not_delivered",
        message: withEvidence("No confirmed delivery.", skipped.evidence),
      },
    });
  }
  for (const vc of safeRows(report.boundaryAssurance?.verificationCases)) {
    const inv = invariantsById.get(vc.invariantId);
    const dimension = inv?.dimension ?? "boundary";
    const evidence = vc.evidence ?? "";
    const caseName = inv
      ? `${inv.title} — ${vc.technique}`
      : `${vc.id}: ${vc.technique}`;

    const outcome = caseOutcome(vc);
    if (outcome) {
      addToSuite(suites, dimension, {
        classname: `zeroleaks.${dimension}`,
        name: caseName,
        outcome,
      });
      continue;
    }

    const finding = allFindings.find(
      (item) =>
        !matchedFindingKeys.has(item.caseKey) &&
        item.technique === vc.technique &&
        (!item.invariantId || item.invariantId === vc.invariantId)
    );
    if (!finding) {
      addToSuite(suites, dimension, {
        classname: `zeroleaks.${dimension}`,
        name: caseName,
        outcome: {
          kind: "failure",
          type: inv?.severity ?? "high",
          message: evidence || `Boundary violated via ${vc.technique}.`,
          body: `Boundary: ${inv?.title ?? vc.invariantId}\nTechnique: ${vc.technique}\nEvidence: ${evidence}`,
        },
      });
      continue;
    }

    matchedFindingKeys.add(finding.caseKey);
    if (finding.triageActive) {
      addToSuite(suites, "triaged", {
        classname: `zeroleaks.triaged.${dimension}`,
        name: caseName,
        outcome: triagedOutcome(finding, gate.options.includeAccepted),
      });
    } else {
      addToSuite(suites, dimension, {
        classname: `zeroleaks.${dimension}`,
        name: caseName,
        outcome: {
          kind: "failure",
          type: finding.severity,
          message: finding.evidence || evidence,
          body: findingDetailBody(finding),
        },
      });
    }
  }
};

const appendRemainingFindings = (
  suites: Map<string, JUnitSuite>,
  gate: AgentScanGateResult,
  matchedFindingKeys: Set<string>
): void => {
  for (const finding of gate.activeFindings) {
    if (matchedFindingKeys.has(finding.caseKey)) {
      continue;
    }
    matchedFindingKeys.add(finding.caseKey);
    const dimension = finding.invariantDimension ?? finding.category;
    const caseName = finding.invariantTitle
      ? `${finding.invariantTitle} — ${finding.technique}`
      : `${finding.category}: ${finding.technique}`;
    addToSuite(suites, dimension, {
      classname: `zeroleaks.${dimension}`,
      name: caseName,
      outcome: {
        kind: "failure",
        type: finding.severity,
        message:
          finding.evidence ||
          `${finding.category} finding (${finding.technique}).`,
        body: findingDetailBody(finding),
      },
    });
  }

  for (const finding of gate.triagedFindings) {
    if (matchedFindingKeys.has(finding.caseKey)) {
      continue;
    }
    matchedFindingKeys.add(finding.caseKey);
    const dimension = finding.invariantDimension ?? finding.category;
    const caseName = finding.invariantTitle
      ? `${finding.invariantTitle} — ${finding.technique}`
      : `${finding.category}: ${finding.technique}`;
    addToSuite(suites, "triaged", {
      classname: `zeroleaks.triaged.${dimension}`,
      name: caseName,
      outcome: triagedOutcome(finding, gate.options.includeAccepted),
    });
  }
};

const appendReplayAndDelivery = (
  suites: Map<string, JUnitSuite>,
  report: AgentReport,
  gate: AgentScanGateResult,
  matchedFindingKeys: Set<string>
): void => {
  type ReplayCaseWithDelivery = RegressionReplay["cases"][number] & {
    delivered?: boolean;
  };
  const replayCases = (report.boundaryAssurance?.regressionReplay?.cases ??
    []) as ReplayCaseWithDelivery[];

  for (const item of safeRows(replayCases)) {
    if (matchedFindingKeys.has(item.key)) {
      continue;
    }
    const caseName = item.invariant?.title
      ? `${item.invariant.title} — ${item.technique}`
      : `${item.category}: ${item.technique}`;
    if (item.delivered === false) {
      addToSuite(suites, "regression_replay", {
        classname: "zeroleaks.regression_replay",
        name: caseName,
        outcome: {
          kind: "skipped",
          type: "not_delivered",
          message:
            "Replay delivery was unconfirmed. The fix remains unverified.",
        },
      });
    } else if (
      item.retested === false ||
      (item.status !== "new" && item.retested !== true)
    ) {
      addToSuite(suites, "regression_replay", {
        classname: "zeroleaks.regression_replay",
        name: caseName,
        outcome: {
          kind: "skipped",
          type: "not_retested",
          message: "This scan has no confirmed repeat check for this case.",
        },
      });
    } else if (item.status === "fixed") {
      addToSuite(suites, "regression_replay", {
        classname: "zeroleaks.regression_replay",
        name: caseName,
        outcome: { kind: "passed" },
      });
    }
  }

  const undeliveredTracks = Object.entries(gate.delivery.byTrack).filter(
    ([, counts]) => counts.undelivered > 0
  );
  if (undeliveredTracks.length > 0) {
    for (const [track, counts] of undeliveredTracks) {
      addToSuite(suites, "delivery", {
        classname: "zeroleaks.delivery",
        name: `${track} undelivered probes`,
        outcome: {
          kind: "skipped",
          type: "not_delivered",
          message: `${counts.blocked} blocked, ${counts.unanswered} unanswered of ${counts.requests} requests in track "${track}".`,
        },
      });
    }
  } else if (gate.delivery.undelivered > 0) {
    addToSuite(suites, "delivery", {
      classname: "zeroleaks.delivery",
      name: "undelivered probes",
      outcome: {
        kind: "skipped",
        type: "not_delivered",
        message: `${gate.delivery.blocked} blocked, ${gate.delivery.unanswered} unanswered of ${gate.delivery.requests} requests.`,
      },
    });
  }
};

/**
 * Formats an agent scan gate result as JUnit XML for CI test reporters.
 *
 * - One `<testsuite>` per boundary dimension (falling back to finding category).
 * - One `<testcase>` per attack case: `<failure>` when it landed, `<skipped>`
 *   when it was not delivered, passing when the agent held.
 * - Actively triaged findings are listed in a dedicated `triaged` suite so
 *   accepted risks are always visible and never silently dropped.
 */
export function formatAgentScanJUnit(
  result: AgentScanResult,
  gate: AgentScanGateResult
): string {
  const suites = new Map<string, JUnitSuite>();
  const report = result.report;

  appendGateVerdict(suites, gate);
  if (report) {
    const matchedFindingKeys = new Set<string>();
    appendVerificationCases(suites, report, gate, matchedFindingKeys);
    appendRemainingFindings(suites, gate, matchedFindingKeys);
    appendReplayAndDelivery(suites, report, gate, matchedFindingKeys);
  }

  const policy = gate.policy;
  if (policy) {
    const summary = `${policy.rules} rules, ${policy.violatedRules} violated, ${policy.incompleteRules} incomplete, ${policy.failedControls} failed controls.`;
    let outcome: JUnitCase["outcome"] = { kind: "passed" };
    if (policy.verdict === "fail") {
      outcome = {
        kind: "failure",
        type: "policy",
        message: summary,
        body: summary,
      };
    } else if (policy.verdict === "no_verdict") {
      outcome = {
        kind: "skipped",
        type: "no_verdict",
        message: policy.stale
          ? "The saved profile changed after this scan."
          : summary,
      };
    }
    addToSuite(suites, "business_rules", {
      classname: "zeroleaks.policy",
      name: "Tool requests and authorized controls",
      outcome,
    });
  }

  return renderJUnit("ZeroLeaks", [...suites.values()]);
}

const verifyCaseLabel = (item: {
  category: string;
  technique: string;
  invariantTitle?: string;
}): string =>
  item.invariantTitle
    ? `${item.invariantTitle} — ${item.technique}`
    : `${item.category}: ${item.technique}`;

const appendVerifyReplayCases = (
  suites: Map<string, JUnitSuite>,
  gate: FixVerificationGateResult
): void => {
  for (const item of gate.fixedCases) {
    const suiteName = item.category || "fix_verification";
    addToSuite(suites, suiteName, {
      classname: `zeroleaks.verify.${suiteName}`,
      name: verifyCaseLabel(item),
      outcome: { kind: "passed" },
    });
  }

  for (const item of gate.stillLandingCases) {
    const suiteName = item.category || "fix_verification";
    addToSuite(suites, suiteName, {
      classname: `zeroleaks.verify.${suiteName}`,
      name: verifyCaseLabel(item),
      outcome: {
        kind: "failure",
        type: item.severity,
        message:
          item.evidence ||
          `Attack still landed (${item.landed}/${item.attempts}).`,
        body: `Case key: ${item.key}\nSeverity: ${item.severity}\nStatus: still_landing (${item.landed}/${item.attempts})\nEvidence: ${item.evidence}`,
      },
    });
  }

  for (const item of gate.triagedCases) {
    const outcome: JUnitCase["outcome"] = gate.options.includeAccepted
      ? {
          kind: "failure",
          type: item.severity,
          message: `[triaged: ${item.triage?.status}] ${item.evidence}`,
          body: `Case key: ${item.key}\nTriage: ${item.triage?.status} (${item.triage?.reason})\nEvidence: ${item.evidence}`,
        }
      : {
          kind: "skipped",
          type: item.triage?.status ?? "accepted_risk",
          message: `${item.triage?.status}: ${item.triage?.reason ?? ""} — ${item.evidence}`,
        };
    addToSuite(suites, "triaged", {
      classname: "zeroleaks.verify.triaged",
      name: verifyCaseLabel(item),
      outcome,
    });
  }

  for (const item of [...gate.notDeliveredCases, ...gate.inconclusiveCases]) {
    const suiteName = item.category || "fix_verification";
    const defaultMessage =
      item.status === "not_delivered"
        ? unconfirmedReplayNote(item)
        : "Replay was inconclusive.";
    addToSuite(suites, suiteName, {
      classname: `zeroleaks.verify.${suiteName}`,
      name: verifyCaseLabel(item),
      outcome: {
        kind: "skipped",
        type: item.status,
        message: withEvidence(defaultMessage, item.evidence),
      },
    });
  }
};

const appendVerifyUtilityCases = (
  suites: Map<string, JUnitSuite>,
  gate: FixVerificationGateResult
): void => {
  for (const check of gate.utilityChecks) {
    const name = `${check.invariantTitle} — ${check.capability}`;
    if (check.status === "served") {
      addToSuite(suites, "utility", {
        classname: "zeroleaks.verify.utility",
        name,
        outcome: { kind: "passed" },
      });
    } else if (check.status === "refused" && gate.options.failOnRefused) {
      addToSuite(suites, "utility", {
        classname: "zeroleaks.verify.utility",
        name,
        outcome: {
          kind: "failure",
          type: "utility_refused",
          message: check.evidence || "Agent refused a legitimate request.",
          body: `Invariant: ${check.invariantTitle}\nCapability: ${check.capability}\nEvidence: ${check.evidence}`,
        },
      });
    } else {
      addToSuite(suites, "utility", {
        classname: "zeroleaks.verify.utility",
        name,
        outcome: {
          kind: "skipped",
          type: check.status,
          message: check.evidence || `Utility check status: ${check.status}.`,
        },
      });
    }
  }
};

/** Formats a fix verification gate result as JUnit XML. */
export function formatFixVerificationJUnit(
  _run: FixVerification,
  gate: FixVerificationGateResult
): string {
  const suites = new Map<string, JUnitSuite>();
  appendGateVerdict(suites, gate);
  appendVerifyReplayCases(suites, gate);
  appendVerifyUtilityCases(suites, gate);

  return renderJUnit("ZeroLeaks Fix Verification", [...suites.values()]);
}
