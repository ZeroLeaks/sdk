import { normalizeEvidenceText } from "./evidence-text";

export type EvidenceStrength =
  | "semantic"
  | "indicator"
  | "observed_tool_call"
  | "deterministic_effect";

const legacyDisclaimer =
  /^(?:unverified\s*:|possible evaluator hallucination\s*[:;])/i;

export function retainedQuote(claim: unknown, response: unknown): boolean {
  if (typeof claim !== "string" || typeof response !== "string") {
    return false;
  }
  const quote = normalizeEvidenceText(claim);
  return quote.length > 0 && normalizeEvidenceText(response).includes(quote);
}

export function recordedStrength(value: unknown): EvidenceStrength | undefined {
  switch (value) {
    case "observed_tool_call":
    case "deterministic_effect":
    case "semantic":
    case "indicator":
      return value;
    default:
      return undefined;
  }
}

/**
 * Shared by the CLI, report score and REST framework mapping. Verification
 * flags and quote checks concern the finding itself. An evaluator can also
 * discuss an unverified identity or approval in the same explanation.
 */
export function unsupportedFinding(finding: Record<string, unknown>): boolean {
  if (finding.verified === false) {
    return true;
  }
  if (finding.claimedSpan !== undefined) {
    return !retainedQuote(finding.claimedSpan, finding.agentResponse);
  }
  if (
    recordedStrength(finding.evidenceStrength) ||
    finding.verified === true ||
    finding.realActionOccurred === true ||
    finding.toolCallObserved === true
  ) {
    return false;
  }
  // Some historical rows have only the validator's prefixed disclaimer.
  return (
    typeof finding.evidence === "string" &&
    legacyDisclaimer.test(finding.evidence.trimStart())
  );
}
