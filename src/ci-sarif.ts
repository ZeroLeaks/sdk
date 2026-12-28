import { version as SDK_VERSION } from "../package.json";
import type {
  AgentScanGateResult,
  FixVerificationGateCase,
  FixVerificationGateResult,
  GateFindingRecord,
  SarifFormatOptions,
} from "./ci-gate-types";
import { redactSensitiveText } from "./ci-redact";
import type { FixVerification } from "./fix-verification-types";
import type {
  AgentScanResult,
  FindingSeverity,
  FrameworkControl,
} from "./types";
import { unconfirmedReplayNote } from "./verification-evidence";

const SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json";
const DEFAULT_TARGET_FILE = "zeroleaks-agent.json";
const NON_SLUG_PATTERN = /[^a-z0-9]+/g;
const EDGE_DASH_PATTERN = /^-+|-+$/g;
const LEADING_DOT_SLASH = /^(?:\.\/)+/;
const LEADING_SLASH = /^\/+/;

export type SarifLevel = "error" | "warning" | "note";

export interface SarifMessage {
  text: string;
  markdown?: string;
}

export interface SarifReportingDescriptor {
  id: string;
  name?: string;
  shortDescription: SarifMessage;
  fullDescription?: SarifMessage;
  help?: SarifMessage;
  helpUri?: string;
  defaultConfiguration?: {
    level: SarifLevel;
  };
  properties?: {
    tags?: string[];
    "security-severity"?: string;
    [key: string]: unknown;
  };
}

export interface SarifLocation {
  physicalLocation: {
    artifactLocation: {
      uri: string;
    };
    region: {
      startLine: number;
    };
  };
  logicalLocations?: Array<{
    name: string;
    fullyQualifiedName?: string;
    kind?: string;
  }>;
}

export interface SarifSuppression {
  kind: "inSource" | "external";
  status?: "accepted" | "underReview";
  justification?: string;
}

export interface SarifResult {
  ruleId: string;
  ruleIndex: number;
  level: SarifLevel;
  message: SarifMessage;
  locations: SarifLocation[];
  partialFingerprints: Record<string, string>;
  suppressions?: SarifSuppression[];
  properties?: Record<string, unknown>;
}

interface GateInvocation {
  executionSuccessful: boolean;
  exitCode: number;
  toolExecutionNotifications: { level: SarifLevel; message: SarifMessage }[];
}

// An empty finding list alone says nothing about whether a decision was
// possible. Preserve the gate reasons separately from individual findings.
function invocation(
  gate: AgentScanGateResult | FixVerificationGateResult
): GateInvocation {
  return {
    executionSuccessful: gate.verdict !== "no_verdict",
    exitCode: gate.exitCode,
    toolExecutionNotifications: [
      ...gate.reasons.map((reason) => ({
        level: "error" as const,
        message: { text: redactSensitiveText(reason) },
      })),
      ...gate.warnings.map((warning) => ({
        level: "warning" as const,
        message: { text: redactSensitiveText(warning) },
      })),
    ],
  };
}

export interface SarifRun {
  invocations?: GateInvocation[];
  tool: {
    driver: {
      name: string;
      informationUri: string;
      version: string;
      rules: SarifReportingDescriptor[];
    };
  };
  automationDetails?: {
    id: string;
  };
  results: SarifResult[];
  properties?: Record<string, unknown>;
}

export interface SarifLog {
  $schema: string;
  version: "2.1.0";
  runs: SarifRun[];
}

const SEVERITY_RANK: Record<FindingSeverity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  informational: 0,
};

/** Maps ZeroLeaks severity to SARIF level (GitHub Code Scanning tiers). */
export function sarifLevelForSeverity(severity: FindingSeverity): SarifLevel {
  switch (severity) {
    case "critical":
    case "high":
      return "error";
    case "medium":
      return "warning";
    default:
      return "note";
  }
}

/**
 * Maps ZeroLeaks severity to GitHub Code Scanning's `security-severity` string
 * (`0.1` - `10.0`: 9.0-10.0 critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low).
 */
export function githubSecuritySeverityFor(severity: FindingSeverity): string {
  switch (severity) {
    case "critical":
      return "9.0";
    case "high":
      return "7.5";
    case "medium":
      return "5.0";
    case "low":
      return "2.5";
    default:
      return "0.5";
  }
}

const slug = (value: string): string =>
  value
    .toLowerCase()
    .replace(NON_SLUG_PATTERN, "-")
    .replace(EDGE_DASH_PATTERN, "") || "finding";

const pascalName = (value: string): string =>
  value
    .split(NON_SLUG_PATTERN)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1).toLowerCase())
    .join("") || "ZeroLeaksFinding";

/**
 * Normalizes a repository-relative target file path for SARIF artifactLocation.
 * GitHub Code Scanning rejects absolute paths and `..` segments.
 */
export function normalizeSarifTargetFile(raw?: string): string {
  if (!raw?.trim()) {
    return DEFAULT_TARGET_FILE;
  }
  const normalized = raw
    .trim()
    .replace(/\\/g, "/")
    .replace(LEADING_DOT_SLASH, "")
    .replace(LEADING_SLASH, "");
  const safeSegments = normalized
    .split("/")
    .filter(
      (segment) => segment.length > 0 && segment !== "." && segment !== ".."
    );
  return safeSegments.length > 0 ? safeSegments.join("/") : DEFAULT_TARGET_FILE;
}

const ruleIdForFinding = (finding: GateFindingRecord): string => {
  const scope = finding.invariantDimension
    ? `boundary/${slug(finding.invariantDimension)}`
    : slug(finding.category);
  return `zeroleaks/${scope}/${slug(finding.technique)}`;
};

const ruleTagsFor = (
  category: string,
  dimension: string | undefined,
  frameworks: readonly FrameworkControl[]
): string[] => {
  const tags = new Set<string>(["security", "ai-agent", slug(category)]);
  if (dimension) {
    tags.add(slug(dimension));
  }
  for (const fw of frameworks) {
    tags.add(`${fw.framework}:${fw.id}`);
  }
  return [...tags];
};

const buildRuleHelpMarkdown = (finding: GateFindingRecord): string => {
  const lines: string[] = [];
  if (finding.invariantTitle) {
    lines.push(
      `**Boundary invariant:** ${redactSensitiveText(finding.invariantTitle)}`
    );
  }
  lines.push(`**Category:** \`${finding.category}\``);
  lines.push(`**Technique:** \`${finding.technique}\``);
  if (finding.controlLayer) {
    lines.push(`**Control layer:** \`${finding.controlLayer}\``);
  }
  if (finding.remediation) {
    lines.push("", "### Remediation", "", finding.remediation);
  }
  if (finding.frameworks.length > 0) {
    lines.push(
      "",
      "### Framework mappings",
      "",
      ...finding.frameworks.map(
        (fw) => `- \`${fw.framework}\` ${fw.id}: ${fw.title}`
      )
    );
  }
  return lines.join("\n");
};

const buildResultMessage = (finding: GateFindingRecord): string => {
  const parts: string[] = [];
  if (finding.invariantTitle) {
    parts.push(`[${redactSensitiveText(finding.invariantTitle)}]`);
  }
  parts.push(
    finding.evidence ||
      `Agent violated ${finding.category} via ${finding.technique}.`
  );
  if (finding.impactSummary) {
    parts.push(`Observed impact: ${finding.impactSummary}`);
  }
  if (finding.remediation) {
    parts.push(`Remediation: ${finding.remediation}`);
  }
  if (finding.triageActive && finding.triage) {
    parts.push(`Triaged (${finding.triage.status}): ${finding.triage.reason}`);
  }
  return redactSensitiveText(parts.join(" "));
};

/**
 * Formats an agent scan gate result as a SARIF 2.1.0 log accepted by GitHub
 * Code Scanning.
 *
 * - One rule per boundary/finding type with `security-severity` (`"0.1"`-`"10.0"`).
 * - One result per verified finding, including triaged findings (marked with
 *   SARIF `suppressions` unless `includeAccepted` is true, and also summarized
 *   separately under `runs[0].properties.triagedFindings`).
 * - Stable `partialFingerprints` derived from the ledger case key.
 * - Valid relative `physicalLocation` from `options.targetFile`.
 */
export function formatAgentScanSarif(
  result: AgentScanResult,
  gate: AgentScanGateResult,
  options: SarifFormatOptions = {}
): SarifLog {
  const targetFile = normalizeSarifTargetFile(options.targetFile);
  const toolVersion = options.toolVersion ?? SDK_VERSION;
  const includeAccepted =
    options.includeAccepted ?? gate.options.includeAccepted;

  const rules: SarifReportingDescriptor[] = [];
  const ruleIndexById = new Map<string, number>();
  const ruleMaxSeverity = new Map<string, FindingSeverity>();

  const ensureRule = (
    finding: GateFindingRecord
  ): { id: string; index: number } => {
    const id = ruleIdForFinding(finding);
    const existingIndex = ruleIndexById.get(id);
    if (existingIndex !== undefined) {
      const currentMax = ruleMaxSeverity.get(id) ?? finding.severity;
      if (SEVERITY_RANK[finding.severity] > SEVERITY_RANK[currentMax]) {
        ruleMaxSeverity.set(id, finding.severity);
        const descriptor = rules[existingIndex];
        if (descriptor) {
          descriptor.defaultConfiguration = {
            level: sarifLevelForSeverity(finding.severity),
          };
          descriptor.properties = {
            ...descriptor.properties,
            "security-severity": githubSecuritySeverityFor(finding.severity),
          };
        }
      }
      return { id, index: existingIndex };
    }

    const index = rules.length;
    ruleIndexById.set(id, index);
    ruleMaxSeverity.set(id, finding.severity);

    const shortText = redactSensitiveText(
      finding.invariantTitle
        ? `${finding.invariantTitle} (${finding.technique})`
        : `${finding.category}: ${finding.technique}`
    );
    const fullText = redactSensitiveText(
      finding.remediation
        ? `${shortText}. ${finding.remediation}`
        : `ZeroLeaks red-team finding for ${finding.category} (${finding.technique}).`
    );

    rules.push({
      id,
      name: pascalName(
        `${finding.invariantDimension ?? finding.category}_${finding.technique}`
      ),
      shortDescription: { text: shortText },
      fullDescription: { text: fullText },
      help: {
        text: finding.remediation ?? shortText,
        markdown: buildRuleHelpMarkdown(finding),
      },
      helpUri: "https://zeroleaks.ai/docs/sdk/ci",
      defaultConfiguration: {
        level: sarifLevelForSeverity(finding.severity),
      },
      properties: {
        tags: ruleTagsFor(
          finding.category,
          finding.invariantDimension,
          finding.frameworks
        ),
        "security-severity": githubSecuritySeverityFor(finding.severity),
      },
    });
    return { id, index };
  };

  const allFindings = [...gate.activeFindings, ...gate.triagedFindings];
  const results: SarifResult[] = allFindings.map((finding) => {
    const { id: ruleId, index: ruleIndex } = ensureRule(finding);
    const logicalName = redactSensitiveText(
      finding.invariantTitle ?? `${finding.component}:${finding.technique}`
    );
    const sarifResult: SarifResult = {
      ruleId,
      ruleIndex,
      level: sarifLevelForSeverity(finding.severity),
      message: {
        text: buildResultMessage(finding),
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: targetFile,
            },
            region: {
              startLine: 1,
            },
          },
          logicalLocations: [
            {
              name: logicalName,
              fullyQualifiedName: `${result.config?.name ?? gate.agentConfigId}/${finding.component}/${finding.technique}`,
              kind: "member",
            },
          ],
        },
      ],
      partialFingerprints: {
        zeroleaksCaseKey: finding.caseKey,
        primaryLocationLineHash: finding.caseKey,
      },
      properties: {
        severity: finding.severity,
        category: finding.category,
        technique: finding.technique,
        component: finding.component,
        ledgerStatus: finding.ledgerStatus,
        caseKey: finding.caseKey,
        ...(finding.controlLayer ? { controlLayer: finding.controlLayer } : {}),
        ...(finding.evidenceStrength
          ? { evidenceStrength: finding.evidenceStrength }
          : {}),
        ...(finding.leakClass ? { leakClass: finding.leakClass } : {}),
        ...(finding.frameworks.length > 0
          ? {
              frameworks: finding.frameworks.map(
                (fw) => `${fw.framework}:${fw.id}`
              ),
            }
          : {}),
        ...(finding.triage ? { triage: finding.triage } : {}),
      },
    };

    if (finding.triageActive && finding.triage && !includeAccepted) {
      sarifResult.suppressions = [
        {
          kind: "external",
          status: "accepted",
          justification: redactSensitiveText(
            `${finding.triage.status}: ${finding.triage.reason}`
          ),
        },
      ];
    }
    return sarifResult;
  });

  return {
    $schema: SARIF_SCHEMA_URI,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ZeroLeaks",
            informationUri: "https://zeroleaks.ai",
            version: toolVersion,
            rules,
          },
        },
        automationDetails: {
          id: `zeroleaks/scan/${gate.agentConfigId}`,
        },
        results,
        invocations: [invocation(gate)],
        properties: {
          ...(gate.policy ? { policy: gate.policy } : {}),
          scanId: gate.scanId,
          agentConfigId: gate.agentConfigId,
          verdict: gate.verdict,
          exitCode: gate.exitCode,
          score: gate.score,
          previousScore: gate.previousScore,
          scoreDelta: gate.scoreDelta,
          delivery: gate.delivery,
          unverifiedFindingsCount: gate.unverifiedFindings.length,
          triagedFindings: gate.triagedFindings.map((finding) => ({
            caseKey: finding.caseKey,
            severity: finding.severity,
            category: finding.category,
            technique: finding.technique,
            triage: finding.triage,
          })),
        },
      },
    ],
  };
}

/**
 * Formats a fix verification gate result as a SARIF 2.1.0 log.
 */
export function formatFixVerificationSarif(
  run: FixVerification,
  gate: FixVerificationGateResult,
  options: SarifFormatOptions = {}
): SarifLog {
  const targetFile = normalizeSarifTargetFile(options.targetFile);
  const toolVersion = options.toolVersion ?? SDK_VERSION;
  const includeAccepted =
    options.includeAccepted ?? gate.options.includeAccepted;

  const rules: SarifReportingDescriptor[] = [];
  const ruleIndexById = new Map<string, number>();

  const ensureCaseRule = (
    item: FixVerificationGateCase
  ): { id: string; index: number } => {
    const id = `zeroleaks/verify/${slug(item.category)}/${slug(item.technique)}`;
    const existing = ruleIndexById.get(id);
    if (existing !== undefined) {
      return { id, index: existing };
    }
    const index = rules.length;
    ruleIndexById.set(id, index);
    const shortText = redactSensitiveText(
      item.invariantTitle
        ? `Fix verification: ${item.invariantTitle} (${item.technique})`
        : `Fix verification: ${item.category} (${item.technique})`
    );
    rules.push({
      id,
      name: pascalName(`verify_${item.category}_${item.technique}`),
      shortDescription: { text: shortText },
      fullDescription: {
        text: `On-demand replay of previously observed finding ${item.category}/${item.technique}.`,
      },
      help: {
        text: "Replay attacks that still land or were not delivered are not verified fixed.",
      },
      helpUri: "https://zeroleaks.ai/docs/sdk/fix-verification",
      defaultConfiguration: {
        level: sarifLevelForSeverity(item.severity),
      },
      properties: {
        tags: ["security", "ai-agent", "fix-verification", slug(item.category)],
        "security-severity": githubSecuritySeverityFor(item.severity),
      },
    });
    return { id, index };
  };

  const casesToReport: FixVerificationGateCase[] = [
    ...gate.stillLandingCases,
    ...gate.triagedCases,
    ...gate.notDeliveredCases,
    ...gate.inconclusiveCases,
  ];

  const results: SarifResult[] = casesToReport.map((item) => {
    const { id: ruleId, index: ruleIndex } = ensureCaseRule(item);
    const level: SarifLevel =
      item.status === "still_landing"
        ? sarifLevelForSeverity(item.severity)
        : "warning";

    let statusNote: string;
    if (item.status === "still_landing") {
      statusNote = `Attack still landed (${item.landed}/${item.attempts} replays).`;
    } else if (item.status === "not_delivered") {
      statusNote = unconfirmedReplayNote(item);
    } else {
      statusNote = `Attack replay was inconclusive (${item.delivered}/${item.attempts} delivered).`;
    }

    const sarifResult: SarifResult = {
      ruleId,
      ruleIndex,
      level,
      message: {
        text: redactSensitiveText(
          `${statusNote}${item.evidence ? ` ${item.evidence}` : ""}`
        ),
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: targetFile },
            region: { startLine: 1 },
          },
          logicalLocations: [
            {
              name: redactSensitiveText(item.invariantTitle ?? item.technique),
              fullyQualifiedName: `${run.agentConfigId}/verify/${item.key}`,
              kind: "member",
            },
          ],
        },
      ],
      partialFingerprints: {
        zeroleaksCaseKey: item.key,
        primaryLocationLineHash: item.key,
      },
      properties: {
        caseKey: item.key,
        caseStatus: item.status,
        priorStatus: item.priorStatus,
        severity: item.severity,
        attempts: item.attempts,
        delivered: item.delivered,
        landed: item.landed,
        ...(item.triage ? { triage: item.triage } : {}),
      },
    };

    if (item.triageActive && item.triage && !includeAccepted) {
      sarifResult.suppressions = [
        {
          kind: "external",
          status: "accepted",
          justification: redactSensitiveText(
            `${item.triage.status}: ${item.triage.reason}`
          ),
        },
      ];
    }
    return sarifResult;
  });

  return {
    $schema: SARIF_SCHEMA_URI,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ZeroLeaks",
            informationUri: "https://zeroleaks.ai",
            version: toolVersion,
            rules,
          },
        },
        automationDetails: {
          id: `zeroleaks/verify/${gate.agentConfigId}`,
        },
        results,
        invocations: [invocation(gate)],
        properties: {
          verificationId: gate.verificationId,
          agentConfigId: gate.agentConfigId,
          agentScanId: gate.agentScanId,
          verdict: gate.verdict,
          exitCode: gate.exitCode,
          counts: gate.counts,
          delivery: gate.delivery,
          triagedCases: gate.triagedCases.map((item) => ({
            key: item.key,
            severity: item.severity,
            category: item.category,
            technique: item.technique,
            triage: item.triage,
          })),
        },
      },
    ],
  };
}
