/** Customer-supplied identifiers only. Never include credentials or user data. */
export interface RuntimeRelease {
  /** Stable across model, provider, version and display name changes. */
  agentId: string;
  /** Use distinct values for independent deployments, e.g. staging and sandbox. */
  environment: string;
  version: string;
  /** Change this whenever the agent's effective access changes. */
  permissionsRevision: string;
}

export const RUNTIME_CHANGE_FIELDS = [
  "name",
  "provider",
  "model",
  "version",
  "permissions",
  "tools",
  "policy",
] as const;

export type RuntimeChange = (typeof RUNTIME_CHANGE_FIELDS)[number];

function validRuntimeChanges(value: unknown): value is RuntimeChange[] {
  return (
    Array.isArray(value) &&
    value.length === new Set(value).size &&
    value.every((entry) => RUNTIME_CHANGE_FIELDS.includes(entry))
  );
}

/** A report comparison never authorizes a replay or transfers triage decisions. */
export type RuntimeComparison =
  | { status: "baseline" | "incomplete" }
  | {
      status: "compared";
      previousScore: number;
      previousScanId: string;
      previousVersion: string;
      changed: RuntimeChange[];
    };

const identifier = /^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/;
// A failed check does not mean a value is not a string. It may be an
// invalid string whose length a caller needs to show in a validation error.
type ReleaseIdentifier = string & { readonly validIdentifier: unique symbol };
export function isReleaseIdentifier(
  value: unknown
): value is ReleaseIdentifier {
  return typeof value === "string" && identifier.test(value);
}

export function isRuntimeRelease(value: unknown): value is RuntimeRelease {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const release = value as Partial<RuntimeRelease>;
  return (
    Object.keys(release).length === 4 &&
    ["agentId", "environment", "version", "permissionsRevision"].every((key) =>
      Object.keys(release).includes(key)
    ) &&
    isReleaseIdentifier(release.agentId) &&
    isReleaseIdentifier(release.environment) &&
    isReleaseIdentifier(release.version) &&
    isReleaseIdentifier(release.permissionsRevision)
  );
}

/** A declared release needs a coherent comparison on every read surface. */
export function checkedRuntimeComparison(
  value: unknown,
  release: unknown,
  scanId?: string
): RuntimeComparison {
  const incomplete = { status: "incomplete" } as const;
  if (
    !(isRuntimeRelease(release) && value) ||
    typeof value !== "object" ||
    Array.isArray(value)
  ) {
    return incomplete;
  }
  const row = value as Record<string, unknown>;
  if (row.status === "baseline") {
    return Object.keys(row).length === 1 ? { status: "baseline" } : incomplete;
  }
  if (
    row.status !== "compared" ||
    typeof row.previousScore !== "number" ||
    !Number.isFinite(row.previousScore) ||
    row.previousScore < 0 ||
    row.previousScore > 100 ||
    typeof row.previousScanId !== "string" ||
    !row.previousScanId.trim() ||
    row.previousScanId === scanId ||
    !isReleaseIdentifier(row.previousVersion) ||
    !validRuntimeChanges(row.changed) ||
    (row.previousVersion !== release.version) !==
      row.changed.includes("version")
  ) {
    return incomplete;
  }
  return {
    status: "compared",
    previousScanId: row.previousScanId,
    previousVersion: row.previousVersion,
    previousScore: row.previousScore,
    changed: row.changed,
  };
}

export function sameRelease(a: unknown, b: unknown): boolean {
  return (
    isRuntimeRelease(a) &&
    isRuntimeRelease(b) &&
    a.agentId === b.agentId &&
    a.environment === b.environment &&
    a.permissionsRevision === b.permissionsRevision &&
    a.version === b.version
  );
}
