/** Keep the public descriptor from Shield's mcp-link on an independent channel. */
export interface ShieldReceiptPin {
  scanId: string;
  publicKey: string;
  policySha256: string;
  toolHashes: string[];
}

interface DecisionCounts {
  toolSha256: string;
  forwarded: number;
  refused: number;
  otherBlocked: number;
  forwardedAt: number;
  refusedAt: number;
}

interface Receipt {
  scanId: string;
  connectionId: string;
  publicKey: string;
  policySha256: string;
  session: string;
  sequence: number;
  sentAt: number;
  counts: DecisionCounts[];
  signature: string;
}

interface Connection extends ShieldReceiptPin {
  connectionId: string;
  issuedAt: number;
  expiresAt: number;
  receivedAt: number;
  revokedAt?: number;
  receipt?: Receipt;
}

const hash = /^[a-f0-9]{64}$/;
const keyPattern = /^04[a-f0-9]{128}$/;
const signaturePattern = /^[a-f0-9]{128}$/;
const hour = 3_600_000;

function decodeHex(text: string) {
  const bytes = new Uint8Array(text.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = Number.parseInt(text.slice(2 * i, 2 * i + 2), 16);
  }
  return bytes;
}

// Independently encode Shield's ordered, versioned signing tuple. Both the
// hosted receiver and the standalone verifier use this function.
export async function authenticReceipt(receipt: Receipt): Promise<boolean> {
  try {
    if (
      !(
        keyPattern.test(receipt.publicKey) &&
        signaturePattern.test(receipt.signature)
      )
    ) {
      return false;
    }
    const key = await crypto.subtle.importKey(
      "raw",
      decodeHex(receipt.publicKey),
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    const message = JSON.stringify([
      "zeroleaks.shield.receipt.v1",
      receipt.scanId,
      receipt.connectionId,
      receipt.publicKey,
      receipt.policySha256,
      receipt.session,
      receipt.sequence,
      receipt.sentAt,
      receipt.counts.map((row) => [
        row.toolSha256,
        row.forwarded,
        row.refused,
        row.otherBlocked,
        row.forwardedAt,
        row.refusedAt,
      ]),
    ]);
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      decodeHex(receipt.signature),
      new TextEncoder().encode(message)
    );
  } catch {
    return false;
  }
}

export function validPin(value: ShieldReceiptPin): boolean {
  return Boolean(
    value &&
      typeof value.scanId === "string" &&
      value.scanId &&
      typeof value.publicKey === "string" &&
      keyPattern.test(value.publicKey) &&
      typeof value.policySha256 === "string" &&
      hash.test(value.policySha256) &&
      Array.isArray(value.toolHashes) &&
      value.toolHashes.length > 0 &&
      value.toolHashes.length <= 16 &&
      new Set(value.toolHashes).size === value.toolHashes.length &&
      value.toolHashes.every(
        (entry) => typeof entry === "string" && hash.test(entry)
      )
  );
}

export function matchesPin(
  evidence: Record<string, unknown>,
  pin: ShieldReceiptPin
): boolean {
  const link = evidence.shieldProxy as Connection | undefined;
  return Boolean(
    link?.receipt &&
      link.revokedAt === undefined &&
      evidence.scanId === pin.scanId &&
      link.publicKey === pin.publicKey &&
      link.policySha256 === pin.policySha256 &&
      JSON.stringify(link.toolHashes) === JSON.stringify(pin.toolHashes)
  );
}

function currentDecision(
  row: DecisionCounts,
  issuedAt: number,
  sentAt: number,
  now: number
): boolean {
  return (
    Number.isSafeInteger(row.forwarded) &&
    row.forwarded > 0 &&
    Number.isSafeInteger(row.refused) &&
    row.refused > 0 &&
    [row.forwardedAt, row.refusedAt].every(
      (at) =>
        Number.isSafeInteger(at) &&
        at >= issuedAt &&
        at <= sentAt &&
        now - at < hour
    )
  );
}

/** A disconnected account can opt out. A policy requiring a pin separately
 * rejects missing and revoked connections, including historical exports. */
export async function currentShieldEvidence(
  evidence: Record<string, unknown>
): Promise<boolean> {
  const link = evidence.shieldProxy as Connection | undefined;
  if (link === undefined || link.revokedAt !== undefined) {
    return true;
  }
  const receipt = link.receipt;
  const now = Date.now();
  return Boolean(
    receipt &&
      validPin(link) &&
      link.scanId === evidence.scanId &&
      receipt.scanId === link.scanId &&
      receipt.connectionId === link.connectionId &&
      receipt.policySha256 === link.policySha256 &&
      receipt.publicKey === link.publicKey &&
      Number.isSafeInteger(link.issuedAt) &&
      Number.isSafeInteger(link.expiresAt) &&
      now < link.expiresAt &&
      link.expiresAt - link.issuedAt <= 24 * hour &&
      Number.isSafeInteger(link.receivedAt) &&
      link.receivedAt >= link.issuedAt &&
      link.receivedAt < link.expiresAt &&
      link.receivedAt <= now + 30_000 &&
      Number.isSafeInteger(receipt.sentAt) &&
      receipt.sentAt < link.expiresAt &&
      receipt.sentAt <= Math.min(now, link.receivedAt) + 30_000 &&
      link.receivedAt - receipt.sentAt <= 120_000 &&
      Array.isArray(receipt.counts) &&
      receipt.counts.length === link.toolHashes.length &&
      receipt.counts.every(
        (row, index) =>
          row.toolSha256 === link.toolHashes[index] &&
          currentDecision(row, link.issuedAt, receipt.sentAt, now)
      ) &&
      (await authenticReceipt(receipt))
  );
}
