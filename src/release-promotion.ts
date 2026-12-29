import { CI_GATE_EXIT_CODES } from "./ci-gate-types";
import {
  canonicalReleaseJson,
  inspectReleasePackage,
  type ReleaseAnchor,
} from "./release-package";
import { recordOf } from "./report-delivery";
import { type RuntimeRelease, sameRelease } from "./runtime-release";
import { matchesPin, type ShieldReceiptPin, validPin } from "./shield-receipt";
import { evaluateWorkflowGate, type WorkflowGateInput } from "./workflow-gate";

interface ReviewedPlan {
  reportKind: "runtime" | "endpoint";
  evidenceSha256: string;
  configurationSha256: string;
  /** Workspace sequence of report.release_reviewed, not report.exported. */
  reviewSequence: number;
  release: RuntimeRelease;
  required: WorkflowGateInput["required"];
  requireShieldReview: boolean;
  /** Explicit null when the plan does not require signed decisions. */
  requireShieldReceipt: ShieldReceiptPin | null;
}

export interface ReleasePromotionInput {
  /** The private JSON export, checked against a separate workspace audit event. */
  json: string;
  anchor: ReleaseAnchor;
  workflows: WorkflowGateInput;
  /** Protected CI record, independently approved before collecting observations. */
  reviewedPlan?: ReviewedPlan;
  /** Require a current member review with no gaps. This is never a proof of enforcement. */
  requireShieldReview?: boolean;
  /** Pin an independently retained mcp-link descriptor, including selected tools. */
  requireShieldReceipt?: ShieldReceiptPin;
}

function sameTarget(
  evidence: Record<string, unknown>,
  release: RuntimeRelease
): boolean {
  const config = recordOf(evidence.configuration);
  if (evidence.reportKind === "runtime") {
    return sameRelease(config?.release, release);
  }
  return (
    evidence.reportKind === "endpoint" &&
    config?.agentId === release.agentId &&
    config.controlRevision === release.version
  );
}

function shieldReview(
  evidence: Record<string, unknown>,
  reviewSequence?: number
): "absent" | "reported_complete" | "reported_gaps" {
  const review = recordOf(evidence.shield);
  if (
    !review ||
    review.scanId !== evidence.scanId ||
    review.basis !== "reported_by_member"
  ) {
    return "absent";
  }
  const counts = recordOf(review.counts);
  if (
    !(counts && reviewSequence) ||
    typeof review.recordedAt !== "number" ||
    !Number.isSafeInteger(review.recordedAt) ||
    review.recordedAt < 1 ||
    typeof review.sequence !== "number" ||
    !Number.isSafeInteger(review.sequence) ||
    review.sequence < 1 ||
    review.sequence >= reviewSequence ||
    typeof counts.configured !== "number" ||
    typeof counts.refusal_logged !== "number" ||
    !Number.isSafeInteger(counts.configured) ||
    counts.configured < 0 ||
    !Number.isSafeInteger(counts.refusal_logged) ||
    counts.refusal_logged < 0
  ) {
    return "reported_gaps";
  }
  const total = counts.configured + counts.refusal_logged;
  return total > 0 &&
    total <= 1024 &&
    counts.missing === 0 &&
    counts.unchecked === 0 &&
    counts.partial === 0
    ? "reported_complete"
    : "reported_gaps";
}

type PlanStatus =
  | "not_supplied"
  | "unconfirmed"
  | "different_review"
  | "different_configuration"
  | "different_release"
  | "different_workflows"
  | "matched";

// Compare the complete definitions, including state projections, rule values
// and receipt fields. An unchanged workflow revision alone proves none of these.
function checkPlan(
  supplied: boolean,
  plan: ReviewedPlan | undefined,
  workflows: WorkflowGateInput,
  snapshot: Awaited<ReturnType<typeof inspectReleasePackage>>
): PlanStatus {
  if (!supplied) {
    return "not_supplied";
  }
  const { evidence, reviewSequence, evidenceSha256 } = snapshot;
  if (
    !(plan && evidence && reviewSequence) ||
    typeof plan.requireShieldReview !== "boolean" ||
    (plan.requireShieldReceipt !== null && !validPin(plan.requireShieldReceipt))
  ) {
    return "unconfirmed";
  }
  if (
    plan.reportKind !== evidence.reportKind ||
    plan.reviewSequence !== reviewSequence ||
    plan.evidenceSha256 !== evidenceSha256
  ) {
    return "different_review";
  }
  if (plan.configurationSha256 !== evidence.configurationSha256) {
    return "different_configuration";
  }
  if (
    !(
      sameRelease(plan.release, workflows.release) &&
      sameTarget(evidence, plan.release)
    )
  ) {
    return "different_release";
  }
  try {
    return canonicalReleaseJson(plan.required) ===
      canonicalReleaseJson(workflows.required)
      ? "matched"
      : "different_workflows";
  } catch {
    return "unconfirmed";
  }
}

/** Offline. Combine the audited decision with fresh local checks without uploading fixture data. */
export async function evaluateReleasePromotion(input: ReleasePromotionInput) {
  if (
    input.requireShieldReview !== undefined &&
    typeof input.requireShieldReview !== "boolean"
  ) {
    throw new TypeError("requireShieldReview must be a boolean.");
  }
  const { json, anchor } = input;
  if (
    input.requireShieldReceipt !== undefined &&
    !validPin(input.requireShieldReceipt)
  ) {
    throw new TypeError(
      "requireShieldReceipt must be a public Shield link descriptor."
    );
  }
  // Snapshot definitions before the first await. Keep the original observation
  // handles for the in-process execution receipt verifier.
  const supplied = "reviewedPlan" in input;
  const plan = structuredClone(input.reviewedPlan);
  const manifest = structuredClone({
    release: input.workflows.release,
    required: input.workflows.required,
  });
  const local = { ...manifest, observations: input.workflows.observations };
  const workflows = evaluateWorkflowGate(local);
  const requireShieldReview =
    input.requireShieldReview || plan?.requireShieldReview;
  const pins = [
    structuredClone(input.requireShieldReceipt),
    plan?.requireShieldReceipt,
  ].filter((pin): pin is ShieldReceiptPin => pin != null);
  const snapshot = await inspectReleasePackage(json, anchor);
  const { evidence, review, reviewSequence } = snapshot;
  const planStatus = checkPlan(supplied, plan, local, snapshot);
  const matched = Boolean(evidence && sameTarget(evidence, manifest.release));
  const shield =
    matched && evidence ? shieldReview(evidence, reviewSequence) : "absent";
  const decision = matched ? review.decision : "unknown";
  const signedShield = Boolean(
    evidence &&
      decision === "approved" &&
      pins.length &&
      pins.every((pin) => validPin(pin) && matchesPin(evidence, pin))
  );
  const summary = {
    ...(pins.length ? { signedShield } : {}),
    plan: planStatus,
    workflows,
    review: { integrity: review.integrity, matched, decision },
    shield,
  };
  if (decision === "held" || workflows.verdict === "fail") {
    return {
      ...summary,
      verdict: "fail",
      passed: false,
      exitCode: CI_GATE_EXIT_CODES.FAIL,
    } as const;
  }
  if (
    decision !== "approved" ||
    (supplied && planStatus !== "matched") ||
    !workflows.passed ||
    (pins.length && !signedShield) ||
    (requireShieldReview && shield !== "reported_complete")
  ) {
    return {
      ...summary,
      verdict: "no_verdict",
      passed: false,
      exitCode: CI_GATE_EXIT_CODES.NO_VERDICT,
    } as const;
  }
  return {
    ...summary,
    verdict: "pass",
    passed: true,
    exitCode: CI_GATE_EXIT_CODES.PASS,
  } as const;
}
