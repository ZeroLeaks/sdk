import { CI_GATE_EXIT_CODES } from "./ci-gate-types";
import { type ReleaseAnchor, verifyReleasePackage } from "./release-package";
import { type RuntimeRelease, sameRelease } from "./runtime-release";
import { matchesPin, type ShieldReceiptPin, validPin } from "./shield-receipt";
import { evaluateWorkflowGate, type WorkflowGateInput } from "./workflow-gate";

export interface ReleasePromotionInput {
  /** The private JSON export, checked against a separate workspace audit event. */
  json: string;
  anchor: ReleaseAnchor;
  workflows: WorkflowGateInput;
  /** Require a current member review with no gaps. This is never a proof of enforcement. */
  requireShieldReview?: boolean;
  /** Pin an independently retained mcp-link descriptor, including selected tools. */
  requireShieldReceipt?: ShieldReceiptPin;
}

function sameTarget(
  evidence: Record<string, unknown>,
  release: RuntimeRelease
) {
  const config = evidence.configuration as Record<string, unknown> | undefined;
  if (evidence.reportKind === "runtime") {
    return sameRelease(config?.release, release);
  }
  return (
    evidence.reportKind === "endpoint" &&
    config?.agentId === release.agentId &&
    config.controlRevision === release.version
  );
}

function shieldReview(evidence: Record<string, unknown>) {
  const review = evidence.shield as
    | { scanId?: string; basis?: string; counts?: Record<string, number> }
    | undefined;
  if (
    !review ||
    review.scanId !== evidence.scanId ||
    review.basis !== "reported_by_member"
  ) {
    return "absent";
  }
  const counts = review.counts;
  return counts &&
    counts.configured + counts.refusal_logged > 0 &&
    counts.missing === 0 &&
    counts.unchecked === 0 &&
    counts.partial === 0
    ? "reported_complete"
    : "reported_gaps";
}

/** Offline. Combine the audited decision with fresh local checks without uploading fixture data. */
export async function evaluateReleasePromotion(input: ReleasePromotionInput) {
  if (
    input.requireShieldReview !== undefined &&
    typeof input.requireShieldReview !== "boolean"
  ) {
    throw new TypeError("requireShieldReview must be a boolean.");
  }
  const { json, anchor, requireShieldReview } = input;
  if (
    input.requireShieldReceipt !== undefined &&
    !validPin(input.requireShieldReceipt)
  ) {
    throw new TypeError(
      "requireShieldReceipt must be a public Shield link descriptor."
    );
  }
  const pin = input.requireShieldReceipt && {
    ...input.requireShieldReceipt,
    toolHashes: [...input.requireShieldReceipt.toolHashes],
  };
  const release = { ...input.workflows.release };
  const workflows = evaluateWorkflowGate(input.workflows);
  const review = await verifyReleasePackage(json, anchor);
  // Parse only the exact immutable text authenticated above. Discard everything
  // but the release binding and the two distinct Shield evidence sources.
  const evidence =
    review.integrity === "matched"
      ? JSON.parse(json).bundle.evidence
      : undefined;
  const matched = Boolean(evidence && sameTarget(evidence, release));
  const shield = matched ? shieldReview(evidence) : "absent";
  const decision = matched ? review.decision : "unknown";
  const signedShield = Boolean(
    matched && decision === "approved" && pin && matchesPin(evidence, pin)
  );
  const summary = {
    ...(pin ? { signedShield } : {}),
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
    !workflows.passed ||
    (pin && !signedShield) ||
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
