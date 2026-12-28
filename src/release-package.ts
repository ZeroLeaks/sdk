import { recordOf } from "./report-delivery";
import { currentShieldEvidence } from "./shield-receipt";
import { withinTriageWindow } from "./triage-window";

/** Pin the server's report.exported metadata through an independent audit channel. */
export interface ReleaseAnchor {
  scanId: string;
  packageSha256: string;
}

type ReviewResult =
  | { integrity: "unconfirmed"; decision: "unknown" }
  | { integrity: "matched"; decision: "approved" | "held" | "unknown" };

const unconfirmed = (): ReviewResult => ({
  integrity: "unconfirmed",
  decision: "unknown",
});

// Same canonical JSON as the workspace audit chain. Input is parsed JSON only.
function canonical(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map(canonical).join(",")}]`;
  }
  const row = recordOf(value);
  if (row) {
    return `{${Object.keys(row)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonical(row[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

async function digest(value: unknown): Promise<string> {
  const bytes = new TextEncoder().encode(canonical(value));
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(hash), (byte) =>
    byte.toString(16).padStart(2, "0")
  ).join("");
}

function activeTriage(value: unknown, now: number): boolean {
  if (value === undefined) {
    return true;
  }
  const row = recordOf(value);
  return Boolean(
    row &&
      typeof row.status === "string" &&
      typeof row.decidedAt === "number" &&
      (row.expiresAt === undefined || typeof row.expiresAt === "number") &&
      withinTriageWindow(
        {
          status: row.status,
          decidedAt: row.decidedAt,
          expiresAt: row.expiresAt,
        },
        now,
        "runner"
      )
  );
}

function risksCurrent(value: unknown): boolean {
  const now = Date.now();
  return (
    Array.isArray(value) &&
    value.every(
      (item) =>
        activeTriage(item?.triage, now) &&
        Array.isArray(item?.observations) &&
        item.observations.every((obs: unknown) =>
          activeTriage(recordOf(obs)?.triage, now)
        )
    )
  );
}

/**
 * Verify a point-in-time workspace export. The independently retained digest
 * is essential. This cannot know about a later withdrawal or deployment.
 */
export async function verifyReleasePackage(
  json: string,
  anchor: ReleaseAnchor
): Promise<ReviewResult> {
  try {
    if (typeof json !== "string") {
      return unconfirmed();
    }
    const file = JSON.parse(json);
    const bundle = file?.bundle;
    const evidence = bundle?.evidence;
    if (
      !(
        anchor.scanId &&
        evidence?.scanId === anchor.scanId &&
        evidence.schema ===
          (evidence.shieldProxy === undefined
            ? "zeroleaks.release-evidence.v1"
            : "zeroleaks.release-evidence.v2") &&
        bundle.workspaceAudit === true &&
        file.packageSha256 === anchor.packageSha256 &&
        (await digest(bundle)) === anchor.packageSha256 &&
        (await digest(evidence)) === bundle.evidenceSha256 &&
        (await digest(evidence.configuration)) === evidence.configurationSha256
      )
    ) {
      return unconfirmed();
    }
    const latest = Array.isArray(bundle.reviews) && bundle.reviews[0];
    const matched = { integrity: "matched" } as const;
    if (latest?.evidenceSha256 !== bundle.evidenceSha256) {
      return { ...matched, decision: "unknown" };
    }
    if (latest.decision === "hold") {
      return { ...matched, decision: "held" };
    }
    const approved =
      latest.decision === "approve" &&
      evidence.recommendation === "review" &&
      risksCurrent(evidence.findings) &&
      (await currentShieldEvidence(evidence));
    return { ...matched, decision: approved ? "approved" : "unknown" };
  } catch {
    return unconfirmed();
  }
}
