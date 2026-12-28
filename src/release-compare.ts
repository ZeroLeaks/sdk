import { CI_GATE_EXIT_CODES, type CiGateExitCode } from "./ci-gate-types";
import {
  type ComponentEvidence,
  RELEASE_COMPONENTS,
  type ReleaseComponent,
  type ReleaseItems,
  type ReleaseSnapshot,
} from "./release-config";

export interface ReleaseConfigChange {
  change: "added" | "removed" | "modified";
  item: string;
  /** For a modified item, the fields whose digests differ. */
  fields?: string[];
}

export interface ReleaseComponentComparison {
  component: ReleaseComponent;
  /** `unknown` means at least one side has no evidence. It is never a match. */
  status: "unchanged" | "changed" | "unknown";
  changes: ReleaseConfigChange[];
  gaps: string[];
}

export interface ReleaseGateOptions {
  failOnChange: ReleaseComponent[];
  requireEvidence: ReleaseComponent[];
}

export interface ReleaseComparisonResult {
  kind: "release_config";
  /** `not_gated` reports changes only. It does not mean the release passed. */
  verdict: "pass" | "fail" | "no_verdict" | "not_gated";
  exitCode: CiGateExitCode;
  comparison: "compared" | "incomplete" | "no_baseline";
  /** `null` when missing evidence leaves the answer open. */
  changed: boolean | null;
  agentId: string;
  environment: string;
  previousVersion: string | null;
  version: string | null;
  components: ReleaseComponentComparison[];
  reasons: string[];
  warnings: string[];
  options: ReleaseGateOptions;
}

const MAX_MARKDOWN_CHANGES = 50;
const REVISION_ITEM = "permissionsRevision";

const itemsOf = (evidence: ComponentEvidence): ReleaseItems =>
  evidence.status === "recorded" ? evidence.items : {};

function compareItems(
  before: ReleaseItems,
  after: ReleaseItems
): ReleaseConfigChange[] {
  const changes: ReleaseConfigChange[] = [];
  const names = new Set([...Object.keys(before), ...Object.keys(after)]);
  for (const item of [...names].sort()) {
    if (!Object.hasOwn(before, item)) {
      changes.push({ change: "added", item });
      continue;
    }
    if (!Object.hasOwn(after, item)) {
      changes.push({ change: "removed", item });
      continue;
    }
    const old = before[item] ?? {};
    const current = after[item] ?? {};
    const fields = [
      ...new Set([...Object.keys(old), ...Object.keys(current)]),
    ].filter((field) => old[field] !== current[field]);
    if (fields.length > 0) {
      changes.push({ change: "modified", item, fields: fields.sort() });
    }
  }
  return changes;
}

function compareComponent(
  component: ReleaseComponent,
  baseline: ReleaseSnapshot,
  current: ReleaseSnapshot
): ReleaseComponentComparison {
  const before = baseline.components[component];
  const after = current.components[component];
  const gaps = [
    ...(before.status === "missing" ? [`Baseline: ${before.detail}`] : []),
    ...(after.status === "missing" ? [`Current: ${after.detail}`] : []),
  ];
  const changes =
    gaps.length === 0 ? compareItems(itemsOf(before), itemsOf(after)) : [];
  if (
    component === "permissions" &&
    baseline.permissionsRevision !== current.permissionsRevision
  ) {
    changes.push({ change: "modified", item: REVISION_ITEM });
  }
  let status: ReleaseComponentComparison["status"] = "unchanged";
  if (changes.length > 0) {
    status = "changed";
  } else if (gaps.length > 0) {
    status = "unknown";
  }
  return { component, status, changes, gaps };
}

function revisionWarnings(
  components: ReleaseComponentComparison[],
  current: ReleaseSnapshot
): string[] {
  const permissions = components.find(
    ({ component }) => component === "permissions"
  );
  const staleLabel =
    current.permissionsRevision !== undefined &&
    permissions?.status === "changed" &&
    !permissions.changes.some(({ item }) => item === REVISION_ITEM);
  return staleLabel
    ? [
        "Permissions changed but permissionsRevision did not. Change it so scans of this release start a new permissions history.",
      ]
    : [];
}

function overallChange(
  components: ReleaseComponentComparison[]
): boolean | null {
  if (components.some(({ status }) => status === "changed")) {
    return true;
  }
  return components.every(({ status }) => status === "unchanged")
    ? false
    : null;
}

function decide(
  failures: string[],
  blockers: string[],
  gated: boolean
): Pick<ReleaseComparisonResult, "verdict" | "exitCode"> {
  if (failures.length > 0) {
    return { verdict: "fail", exitCode: CI_GATE_EXIT_CODES.FAIL };
  }
  if (blockers.length > 0) {
    return { verdict: "no_verdict", exitCode: CI_GATE_EXIT_CODES.NO_VERDICT };
  }
  return {
    verdict: gated ? "pass" : "not_gated",
    exitCode: CI_GATE_EXIT_CODES.PASS,
  };
}

/** Sorts component results into gate failures, blockers and plain warnings. */
function applyGates(
  components: ReleaseComponentComparison[],
  options: ReleaseGateOptions
): { failures: string[]; blockers: string[]; warnings: string[] } {
  const failures: string[] = [];
  const blockers: string[] = [];
  const warnings: string[] = [];
  for (const { component, changes, gaps } of components) {
    const failOnChange = options.failOnChange.includes(component);
    if (failOnChange && changes.length > 0) {
      failures.push(
        `${component} changed: ${changes.length} ${changes.length === 1 ? "difference" : "differences"} from the baseline.`
      );
    }
    if (gaps.length > 0) {
      const required =
        failOnChange || options.requireEvidence.includes(component);
      const message = `${component} could not be compared. ${gaps.join(" ")}`;
      (required ? blockers : warnings).push(message);
    }
  }
  return { failures, blockers, warnings };
}

/**
 * Compares two snapshots taken with the same key. A confirmed change in a
 * gated component fails even when another component has no evidence.
 */
export function compareReleases(
  baseline: ReleaseSnapshot | null,
  current: ReleaseSnapshot,
  options: ReleaseGateOptions
): ReleaseComparisonResult {
  if (
    baseline &&
    (baseline.agentId !== current.agentId ||
      baseline.environment !== current.environment)
  ) {
    throw new Error(
      "The baseline belongs to another agent or environment. Use a separate baseline for each one."
    );
  }
  const gated =
    options.failOnChange.length > 0 || options.requireEvidence.length > 0;
  const components = baseline
    ? RELEASE_COMPONENTS.map((component) =>
        compareComponent(component, baseline, current)
      )
    : [];
  const { failures, blockers, warnings } = applyGates(components, options);
  warnings.push(...revisionWarnings(components, current));
  if (!baseline) {
    (gated ? blockers : warnings).push(
      "No baseline exists at the --baseline path, so nothing was compared."
    );
  }
  const complete = components.every(({ gaps }) => gaps.length === 0);
  let comparison: ReleaseComparisonResult["comparison"] = "no_baseline";
  if (baseline) {
    comparison = complete ? "compared" : "incomplete";
  }
  return {
    kind: "release_config",
    ...decide(failures, blockers, gated),
    comparison,
    changed: baseline ? overallChange(components) : null,
    agentId: current.agentId,
    environment: current.environment,
    previousVersion: baseline?.version ?? null,
    version: current.version ?? null,
    components,
    reasons: failures.length > 0 ? failures : blockers,
    warnings: failures.length > 0 ? [...blockers, ...warnings] : warnings,
    options,
  };
}

const VERDICT_TEXT: Record<ReleaseComparisonResult["verdict"], string> = {
  pass: "PASS",
  fail: "FAIL",
  no_verdict: "NO VERDICT",
  not_gated: "REPORT ONLY",
};

export const releaseStatusLine = (result: ReleaseComparisonResult): string =>
  `ZeroLeaks release configuration: ${VERDICT_TEXT[result.verdict]} (exit ${result.exitCode})`;

function nextSteps(result: ReleaseComparisonResult): string[] {
  const steps: string[] = [];
  if (result.changed) {
    steps.push(
      "Review the listed changes in the files the manifest names, then scan this release.",
      "To accept them, run `zeroleaks-ci baseline` and commit the new baseline with the change."
    );
  }
  if (result.comparison === "incomplete") {
    steps.push(
      'Declare each missing component in the manifest, or set it to `"none"` if the agent has none. Fix any source listed as unreadable, then record the baseline again if its side is missing.'
    );
  }
  if (result.comparison === "no_baseline") {
    steps.push(
      "Run `zeroleaks-ci baseline` on a reviewed release and commit the file, or correct the `--baseline` path."
    );
  }
  return steps;
}

const section = (heading: string, items: string[]): string[] =>
  items.length > 0
    ? [`### ${heading}`, "", ...items.map((item) => `- ${item}`), ""]
    : [];

function changeRows(result: ReleaseComparisonResult): string[] {
  const rows = result.components.flatMap(({ component, changes }) =>
    changes.map(
      ({ change, item, fields }) =>
        `| ${component} | ${change} | \`${item}\` | ${fields?.map((field) => `\`${field}\``).join(", ") ?? ""} |`
    )
  );
  if (rows.length === 0) {
    return [];
  }
  const hidden = rows.length - MAX_MARKDOWN_CHANGES;
  return [
    "### Changes",
    "",
    "| Component | Change | Item | Fields |",
    "| --- | --- | --- | --- |",
    ...rows.slice(0, MAX_MARKDOWN_CHANGES),
    "",
    ...(hidden > 0
      ? [`${hidden} more changes are in the \`--json\` output.`, ""]
      : []),
  ];
}

export function formatReleaseMarkdown(result: ReleaseComparisonResult): string {
  const lines = [
    `## ${releaseStatusLine(result)}`,
    "",
    "| | |",
    "| --- | --- |",
    `| Agent | \`${result.agentId}\` (\`${result.environment}\`) |`,
    `| Baseline version | ${result.previousVersion ? `\`${result.previousVersion}\`` : "not recorded"} |`,
    `| Current version | ${result.version ? `\`${result.version}\`` : "not recorded"} |`,
    ...result.components.map(
      ({ component, status, gaps }) =>
        `| ${component} | ${status}${status === "changed" && gaps.length > 0 ? ", evidence incomplete" : ""} |`
    ),
    "",
    ...section("Gate reasons", result.reasons),
    ...section("Warnings", result.warnings),
    ...changeRows(result),
    ...section("Next steps", nextSteps(result)),
  ];
  return `${lines.join("\n").trimEnd()}\n`;
}
