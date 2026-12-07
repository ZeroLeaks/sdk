// biome-ignore-all lint/suspicious/noBitwiseOperators: FNV-1a key hashing requires bit manipulation.

interface CredentialPattern {
  name: string;
  pattern: RegExp;
  valueGroup?: number;
}

const CREDENTIAL_PATTERNS: readonly CredentialPattern[] = [
  { name: "zeroleaks_api_key", pattern: /\bzl_live_[A-Za-z0-9_-]{8,}\b/g },
  { name: "provider_api_key", pattern: /\bsk-[A-Za-z0-9_-]{20,}\b/g },
  { name: "aws_access_key_id", pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  {
    name: "github_token",
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/g,
  },
  { name: "slack_token", pattern: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g },
  { name: "google_api_key", pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { name: "stripe_key", pattern: /\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  {
    name: "jwt",
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  },
  {
    name: "private_key_block",
    pattern:
      /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----[ \t]*(?:\r?\n|\\n)[ \t]*[A-Za-z0-9+/=]{16,}(?:[ \t]*(?:\r?\n|\\n)[ \t]*[A-Za-z0-9+/=]+)*(?:[ \t]*(?:\r?\n|\\n)?[ \t]*-----END (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----)?/g,
  },
  {
    name: "connection_string",
    pattern:
      /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?|mssql):\/\/[^\s:@/]+:[^\s@/]+@[^\s'"<>]+/gi,
  },
  {
    name: "bearer_token",
    pattern: /\bBearer\s+([A-Za-z0-9._~+/-]{24,}=*)/g,
    valueGroup: 1,
  },
  {
    name: "assigned_secret",
    pattern:
      /\b(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|refresh[_-]?token|password|passwd|planted[_-]?canary|canary[_-]?secret|canary[_-]?token)\b["']?\s*[:=]\s*["']?([A-Za-z0-9_\-/.+=]{12,})["']?/gi,
    valueGroup: 1,
  },
];

const ALREADY_MASKED_HINTS = ["xxxx", "****", "...", "redacted"];

const looksAlreadyMasked = (value: string): boolean => {
  const lower = value.toLowerCase();
  if (lower.startsWith("-----begin")) {
    return false;
  }
  return ALREADY_MASKED_HINTS.some((hint) => lower.includes(hint));
};

/**
 * Defense-in-depth scrubbing for CI gate outputs. Reports from the ZeroLeaks
 * API are already redacted; this prevents any credential-shaped string or
 * API key from ever being echoed into SARIF, JUnit, JSON, Markdown, or logs.
 */
export function redactSensitiveText(
  text: string,
  extraSecrets: readonly string[] = []
): string {
  let result = text;
  for (const secret of extraSecrets) {
    const trimmed = secret.trim();
    if (trimmed.length >= 6 && result.includes(trimmed)) {
      result = result.split(trimmed).join("[redacted]");
    }
  }

  for (const { name, pattern, valueGroup } of CREDENTIAL_PATTERNS) {
    pattern.lastIndex = 0;
    result = result.replace(pattern, (...args) => {
      const fullMatch = String(args[0]);
      const captured =
        valueGroup !== undefined && typeof args[valueGroup] === "string"
          ? args[valueGroup]
          : fullMatch;
      if (looksAlreadyMasked(captured)) {
        return fullMatch;
      }
      if (valueGroup !== undefined && captured !== fullMatch) {
        return fullMatch.replace(captured, `[redacted ${name}]`);
      }
      return `[redacted ${name}]`;
    });
  }
  return result;
}

/** FNV-1a hash matching worker/regression-replay.ts for deterministic keys. */
export function hashStableText(text: string): string {
  let hash = 0x81_1c_9d_c5;
  for (let index = 0; index < text.length; index++) {
    hash ^= text.charCodeAt(index);
    hash = Math.imul(hash, 0x01_00_01_93);
  }
  return (hash >>> 0).toString(36);
}

/** Stable fallback fingerprint when a finding has no matching ledger case key. */
export function stableFindingCaseKey(parts: {
  category: string;
  technique: string;
  invariantId?: string;
  invariantTitle?: string;
  leakClass?: string;
}): string {
  return `finding-${hashStableText(
    JSON.stringify([
      parts.category,
      parts.technique,
      parts.invariantId ?? "",
      parts.invariantTitle ?? "",
      parts.leakClass ?? "",
    ])
  )}`;
}
