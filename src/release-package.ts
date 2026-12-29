import { parseEvidenceJson } from "./evidence-json";
import { recordOf } from "./report-delivery";
import {
  isReleaseIdentifier,
  RUNTIME_CHANGE_FIELDS,
  sameRelease,
} from "./runtime-release";
import {
  currentShieldEvidence,
  type ShieldReceiptPin,
  validPin,
} from "./shield-receipt";
import { currentFindingTriage } from "./triage-window";

/** Pin the server's report.exported metadata through an independent audit channel. */
export interface ReleaseAnchor {
  scanId: string;
  packageSha256: string;
  /** Additional fields from report.exported, when retained. */
  evidenceSha256?: string;
  reportKind?: "runtime" | "endpoint";
}

type ReviewResult =
  | { integrity: "unconfirmed"; decision: "unknown" }
  | { integrity: "matched"; decision: "approved" | "held" | "unknown" };

type Row = Record<string, unknown>;

interface Inspection {
  review: ReviewResult;
  evidence?: Row;
  evidenceSha256?: string;
  reviewSequence?: number;
}

const unconfirmed = (): Inspection => ({
  review: { integrity: "unconfirmed", decision: "unknown" },
});

// Same canonical JSON as the workspace audit chain. Ignore object key order,
// preserve array order and never turn a non-finite input into a literal null.
export function canonicalReleaseJson(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${Array.from(value, canonicalReleaseJson).join(",")}]`;
  }
  const row = recordOf(value);
  if (row) {
    return `{${Object.keys(row)
      .filter((key) => row[key] !== undefined)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalReleaseJson(row[key])}`)
      .join(",")}}`;
  }
  if (
    value !== null &&
    typeof value !== "string" &&
    typeof value !== "boolean" &&
    !Number.isFinite(value)
  ) {
    throw new TypeError("Expected a JSON value.");
  }
  return JSON.stringify(value);
}

async function digest(value: unknown): Promise<string> {
  const bytes = new TextEncoder().encode(canonicalReleaseJson(value));
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(hash), (byte) =>
    byte.toString(16).padStart(2, "0")
  ).join("");
}

function positiveInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

function risksCurrent(value: unknown): boolean {
  const now = Date.now();
  return (
    Array.isArray(value) &&
    value.every((finding) => currentFindingTriage(finding, now, "runner"))
  );
}

const hashPattern = /^[a-f0-9]{64}$/;

// History can be truncated at the old end. Other workspace events make gaps
// normal, but a tie or a newer sequence behind the first row is ambiguous.
function latestReview(value: unknown):
  | {
      sequence: number;
      evidenceSha256: string;
      decision: "approve" | "hold";
    }
  | undefined {
  if (!Array.isArray(value) || value.length > 50) {
    return;
  }
  let sequence = Number.POSITIVE_INFINITY;
  for (const row of value) {
    if (
      !positiveInteger(row?.sequence) ||
      row.sequence >= sequence ||
      !positiveInteger(row.recordedAt) ||
      (row.decision !== "approve" && row.decision !== "hold") ||
      typeof row.evidenceSha256 !== "string" ||
      !hashPattern.test(row.evidenceSha256)
    ) {
      return;
    }
    sequence = row.sequence;
  }
  return value[0];
}

// The exported comparison omits the private previous scan ID and represents
// a baseline with an empty change list, unlike the full runtime scan.
function consistentRelease(kind: unknown, config: Row, review: Row): boolean {
  if (kind === "runtime") {
    const comparison = recordOf(review.runtimeComparison);
    if (
      !(
        sameRelease(config.release, review.runtimeRelease) &&
        Array.isArray(comparison?.changed)
      )
    ) {
      return false;
    }
    if (comparison.status === "baseline") {
      return comparison.changed.length === 0;
    }
    return (
      comparison.status === "compared" &&
      isReleaseIdentifier(comparison.previousVersion) &&
      comparison.changed.length === new Set(comparison.changed).size &&
      comparison.changed.every((field) =>
        RUNTIME_CHANGE_FIELDS.includes(field)
      ) &&
      (comparison.previousVersion !== recordOf(config.release)?.version) ===
        comparison.changed.includes("version") &&
      typeof comparison.previousScore === "number" &&
      comparison.previousScore >= 0 &&
      comparison.previousScore <= 100
    );
  }
  return (
    kind === "endpoint" &&
    isReleaseIdentifier(config.controlRevision) &&
    config.controlRevision === review.controlRevision &&
    typeof config.agentId === "string" &&
    Boolean(config.agentId.trim())
  );
}

function reviewable(evidence: Row): boolean {
  const review = recordOf(evidence.review);
  const config = recordOf(evidence.configuration);
  const coverage = recordOf(evidence.coverage);
  if (
    !(review && config) ||
    evidence.recommendation !== "review" ||
    !Array.isArray(evidence.limits) ||
    evidence.limits.length ||
    evidence.openFindings !== 0 ||
    coverage?.percent !== 100 ||
    coverage.violated !== 0 ||
    coverage.not_delivered !== 0 ||
    coverage.untested !== 0 ||
    !positiveInteger(coverage.tested) ||
    coverage.held !== coverage.tested ||
    coverage.tested !== coverage.applicable ||
    review.zeroAttacks !== false ||
    review.limitedAnalysis ||
    review.privateReviewRequired ||
    review.incompleteEvidence ||
    review.builtInAttacksOnly ||
    [
      review.undeliveredRequests,
      review.undeliveredReplays,
      review.undeliveredCases,
      review.untestedRules,
      review.violatedRules,
      review.failedControls,
      review.inconclusiveControls,
    ].some((count) => count !== 0)
  ) {
    return false;
  }
  return consistentRelease(evidence.reportKind, config, review);
}

// The signature authenticates the selected hashes. Also require the selection
// to resolve to tools on this scan, as the server does at registration.
async function shieldBound(evidence: Row, sequence: number): Promise<boolean> {
  if (evidence.shieldProxy === undefined) {
    return true;
  }
  const link = recordOf(evidence.shieldProxy) as
    | (Row & ShieldReceiptPin)
    | undefined;
  if (
    !link ||
    link.scanId !== evidence.scanId ||
    !positiveInteger(link.auditSequence) ||
    link.auditSequence >= sequence ||
    !validPin(link)
  ) {
    return false;
  }
  if (link.revokedAt !== undefined) {
    return (
      positiveInteger(link.revokedAt) &&
      positiveInteger(link.issuedAt) &&
      link.revokedAt >= link.issuedAt
    );
  }
  const receipt = recordOf(link.receipt);
  if (!(positiveInteger(receipt?.sequence) && positiveInteger(link.issuedAt))) {
    return false;
  }
  const tools = recordOf(evidence.configuration)?.declaredTools;
  if (!Array.isArray(tools)) {
    return false;
  }
  const missing = new Set(link.toolHashes);
  for (const name of tools) {
    if (typeof name === "string" && name) {
      missing.delete(
        await digest(["zeroleaks.shield.tool.v1", evidence.scanId, name])
      );
    }
    if (!missing.size) {
      return await currentShieldEvidence(evidence);
    }
  }
  return false;
}

/** Internal to the SDK. Never include the private evidence in a CI result. */
export async function inspectReleasePackage(
  json: string,
  anchor: ReleaseAnchor
): Promise<Inspection> {
  try {
    if (typeof json !== "string") {
      return unconfirmed();
    }
    const { scanId, packageSha256, reportKind, evidenceSha256 } = anchor;
    const file = recordOf(parseEvidenceJson(json));
    const bundle = recordOf(file?.bundle);
    const evidence = recordOf(bundle?.evidence);
    if (
      !(
        file &&
        bundle &&
        typeof bundle.evidenceSha256 === "string" &&
        typeof scanId === "string" &&
        scanId.trim() &&
        evidence?.scanId === scanId &&
        (reportKind === undefined || reportKind === evidence.reportKind) &&
        (evidenceSha256 === undefined ||
          evidenceSha256 === bundle.evidenceSha256) &&
        evidence.schema ===
          (evidence.shieldProxy === undefined
            ? "zeroleaks.release-evidence.v1"
            : "zeroleaks.release-evidence.v2") &&
        bundle.workspaceAudit === true &&
        file.packageSha256 === packageSha256 &&
        (await digest(bundle)) === packageSha256 &&
        (await digest(evidence)) === bundle.evidenceSha256 &&
        (await digest(evidence.configuration)) === evidence.configurationSha256
      )
    ) {
      return unconfirmed();
    }
    const latest = latestReview(bundle.reviews);
    const snapshot = { evidence, evidenceSha256: bundle.evidenceSha256 };
    const integrity = "matched" as const;
    if (!latest || latest.evidenceSha256 !== bundle.evidenceSha256) {
      return { ...snapshot, review: { integrity, decision: "unknown" } };
    }
    const reviewSequence = latest.sequence;
    if (latest.decision === "hold") {
      return {
        ...snapshot,
        reviewSequence,
        review: { integrity, decision: "held" },
      };
    }
    const approved =
      reviewable(evidence) &&
      risksCurrent(evidence.findings) &&
      (await shieldBound(evidence, reviewSequence));
    return {
      ...snapshot,
      reviewSequence,
      review: { integrity, decision: approved ? "approved" : "unknown" },
    };
  } catch {
    return unconfirmed();
  }
}

/**
 * Verify a point-in-time workspace export. The independently retained digest
 * is essential. This cannot know about a later withdrawal or deployment.
 */
export async function verifyReleasePackage(
  json: string,
  anchor: ReleaseAnchor
): Promise<ReviewResult> {
  return (await inspectReleasePackage(json, anchor)).review;
}
