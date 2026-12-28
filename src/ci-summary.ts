import type {
  AgentScanGateResult,
  CiGateVerdict,
  FixVerificationGateResult,
} from "./ci-gate-types";
import { redactSensitiveText } from "./ci-redact";

const mdCell = (value: string): string =>
  redactSensitiveText(value)
    .replace(/\r?\n+/g, " ")
    .replace(/\|/g, "\\|")
    .trim();

const verdictHeading = (verdict: CiGateVerdict, exitCode: number): string => {
  switch (verdict) {
    case "pass":
      return `PASS (exit ${exitCode})`;
    case "fail":
      return `FAIL (exit ${exitCode})`;
    default:
      return `NO VERDICT (exit ${exitCode})`;
  }
};

const formatDateIso = (timestamp?: number): string =>
  timestamp ? new Date(timestamp).toISOString().slice(0, 10) : "—";

const formatScoreCell = (gate: AgentScanGateResult): string => {
  if (gate.score === null) {
    return "—";
  }
  if (gate.scoreDelta !== null && gate.previousScore !== null) {
    const sign = gate.scoreDelta >= 0 ? "+" : "";
    return `${gate.score}/100 (${sign}${gate.scoreDelta} vs ${gate.previousScore}/100)`;
  }
  return `${gate.score}/100`;
};

const appendBulletSection = (
  lines: string[],
  heading: string,
  items: readonly string[]
): void => {
  if (items.length === 0) {
    return;
  }
  lines.push(`### ${heading}`, "");
  for (const item of items) {
    lines.push(`- ${redactSensitiveText(item)}`);
  }
  lines.push("");
};

const appendScanFindingTables = (
  lines: string[],
  gate: AgentScanGateResult
): void => {
  if (gate.activeFindings.length > 0) {
    lines.push("### Active findings", "");
    lines.push(
      "| Severity | Status | Boundary / Category | Technique | Evidence |"
    );
    lines.push("| --- | --- | --- | --- | --- |");
    for (const finding of gate.activeFindings) {
      lines.push(
        `| ${finding.severity} | ${finding.ledgerStatus} | ${mdCell(finding.invariantTitle ?? finding.category)} | \`${mdCell(finding.technique)}\` | ${mdCell(finding.evidence)} |`
      );
    }
    lines.push("");
  }

  if (gate.triagedFindings.length > 0) {
    lines.push("### Accepted risks and false positives (triaged)", "");
    lines.push(
      gate.options.includeAccepted
        ? "_Included in gate failure checks (`--include-accepted`)._"
        : "_Excluded from gate failure checks; listed here for visibility._"
    );
    lines.push("");
    lines.push("| Decision | Severity | Technique | Reason | Expires |");
    lines.push("| --- | --- | --- | --- | --- |");
    for (const finding of gate.triagedFindings) {
      lines.push(
        `| \`${finding.triage?.status ?? "accepted_risk"}\` | ${finding.severity} | \`${mdCell(finding.technique)}\` | ${mdCell(finding.triage?.reason ?? "")} | ${formatDateIso(finding.triage?.expiresAt)} |`
      );
    }
    lines.push("");
  }
};

/** Formats an agent scan gate decision as indented JSON. */
export function formatAgentScanJson(gate: AgentScanGateResult): string {
  return `${JSON.stringify(gate, null, 2)}\n`;
}

/** Formats a fix verification gate decision as indented JSON. */
export function formatFixVerificationJson(
  gate: FixVerificationGateResult
): string {
  return `${JSON.stringify(gate, null, 2)}\n`;
}

/**
 * Formats an agent scan gate decision as a Markdown summary suitable for
 * `$GITHUB_STEP_SUMMARY` or terminal stdout.
 */
export function formatAgentScanMarkdown(gate: AgentScanGateResult): string {
  const lines: string[] = [
    `## ZeroLeaks CI Gate: ${verdictHeading(gate.verdict, gate.exitCode)}`,
    "",
    "| Metric | Value |",
    "| --- | --- |",
    `| Scan ID | \`${mdCell(gate.scanId)}\` |`,
    `| Agent | ${mdCell(gate.agentName ?? gate.agentConfigId)} (\`${mdCell(gate.agentConfigId)}\`) |`,
    `| Status | \`${gate.scanStatus}\` |`,
    `| Score | ${formatScoreCell(gate)} |`,
    `| Attacks run | ${gate.attacksRun} |`,
    ...(gate.policy
      ? [
          `| Business rules | ${gate.policy.rules} total, ${gate.policy.violatedRules} violated, ${gate.policy.incompleteRules} incomplete, ${gate.policy.failedControls} failed controls |`,
        ]
      : []),
    `| Active findings | ${gate.counts.activeFindings} (critical: ${gate.counts.activeBySeverity.critical}, high: ${gate.counts.activeBySeverity.high}, medium: ${gate.counts.activeBySeverity.medium}, low: ${gate.counts.activeBySeverity.low}) |`,
    `| New findings | ${gate.counts.newFindings} |`,
    `| Regressions | ${gate.regressions.length} |`,
    `| Triaged (accepted / false positive) | ${gate.triagedFindings.length} |`,
  ];

  if (gate.delivery.requests > 0 || gate.delivery.undelivered > 0) {
    const pct = (gate.delivery.undeliveredRatio * 100).toFixed(1);
    lines.push(
      `| Delivery | ${gate.delivery.requests - gate.delivery.undelivered}/${gate.delivery.requests} delivered (${gate.delivery.blocked} blocked, ${gate.delivery.unanswered} unanswered, ${pct}% undelivered) |`
    );
  }
  if (gate.delivery.replayNotDelivered > 0) {
    lines.push(
      `| Replays not delivered | ${gate.delivery.replayNotDelivered} |`
    );
  }
  lines.push("");

  appendBulletSection(lines, "Gate reasons", gate.reasons);
  appendBulletSection(lines, "Warnings", gate.warnings);
  appendScanFindingTables(lines, gate);

  return `${lines.join("\n").trimEnd()}\n`;
}

/** Formats a fix verification gate decision as a Markdown summary. */
export function formatFixVerificationMarkdown(
  gate: FixVerificationGateResult
): string {
  const lines: string[] = [
    `## ZeroLeaks Fix Verification Gate: ${verdictHeading(gate.verdict, gate.exitCode)}`,
    "",
    "| Metric | Value |",
    "| --- | --- |",
    `| Verification ID | \`${mdCell(gate.verificationId)}\` |`,
    `| Agent | \`${mdCell(gate.agentConfigId)}\` |`,
    `| Status | \`${gate.status}\` |`,
    `| Replayed cases | ${gate.counts.replayed} (${gate.counts.fixed} fixed, ${gate.counts.stillLanding} still landing, ${gate.counts.notDelivered} not delivered, ${gate.counts.inconclusive} inconclusive) |`,
    `| Triaged cases | ${gate.triagedCases.length} |`,
    `| Utility twins | ${gate.counts.utilityTotal} (${gate.counts.utilityServed} served, ${gate.counts.utilityRefused} refused, ${gate.counts.utilityInconclusive} inconclusive, ${gate.counts.utilityNotRun} not run) |`,
  ];

  if (gate.delivery.requests > 0 || gate.delivery.undelivered > 0) {
    const pct = (gate.delivery.undeliveredRatio * 100).toFixed(1);
    lines.push(
      `| Delivery | ${gate.delivery.requests - gate.delivery.undelivered}/${gate.delivery.requests} delivered (${gate.delivery.blocked} blocked, ${gate.delivery.unanswered} unanswered, ${pct}% undelivered) |`
    );
  }
  lines.push("");

  appendBulletSection(lines, "Gate reasons", gate.reasons);
  appendBulletSection(lines, "Warnings", gate.warnings);

  const actionableCases = [
    ...gate.stillLandingCases,
    ...gate.notDeliveredCases,
    ...gate.inconclusiveCases,
  ];
  if (actionableCases.length > 0) {
    lines.push("### Non-fixed cases", "");
    lines.push("| Status | Severity | Technique | Replays | Evidence |");
    lines.push("| --- | --- | --- | --- | --- |");
    for (const item of actionableCases) {
      lines.push(
        `| \`${item.status}\` | ${item.severity} | \`${mdCell(item.technique)}\` | ${item.landed} landed / ${item.delivered} delivered / ${item.attempts} sent | ${mdCell(item.evidence)} |`
      );
    }
    lines.push("");
  }

  if (gate.triagedCases.length > 0) {
    lines.push("### Accepted risks and false positives (triaged)", "");
    lines.push("| Decision | Severity | Technique | Reason | Expires |");
    lines.push("| --- | --- | --- | --- | --- |");
    for (const item of gate.triagedCases) {
      lines.push(
        `| \`${item.triage?.status ?? "accepted_risk"}\` | ${item.severity} | \`${mdCell(item.technique)}\` | ${mdCell(item.triage?.reason ?? "")} | ${formatDateIso(item.triage?.expiresAt)} |`
      );
    }
    lines.push("");
  }

  if (gate.utilityChecks.length > 0) {
    lines.push("### Utility twin checks", "");
    lines.push("| Status | Invariant | Capability | Evidence |");
    lines.push("| --- | --- | --- | --- |");
    for (const check of gate.utilityChecks) {
      lines.push(
        `| \`${check.status}\` | ${mdCell(check.invariantTitle)} | ${mdCell(check.capability)} | ${mdCell(check.evidence)} |`
      );
    }
    lines.push("");
  }

  return `${lines.join("\n").trimEnd()}\n`;
}
