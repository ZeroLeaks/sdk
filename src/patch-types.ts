/**
 * Types and runtime validation for deterministic ZeroLeaks `CandidatePatch`
 * overlays shared between the SDK enforcer, worker synthesis, and Convex.
 */

export type CandidatePatchUntrustedSource =
  | "tool_return"
  | "artifact"
  | "memory"
  | "peer"
  | "tool_schema";

export type CandidatePatchOrigin = "authenticated_user" | "system";

export type CandidatePatchApprovalMode = "before_side_effect" | "every_call";

export type CandidatePatchApprovalBinding =
  | "principal"
  | "tenant"
  | "tool"
  | "arguments"
  | "single_use";

export type CandidatePatchToolConstraint =
  | { kind: "deny_tainted_argument"; parameter: string }
  | { kind: "allowed_domains"; parameter: string; domains: string[] }
  | { kind: "max_number"; parameter: string; limit: number }
  | { kind: "forbid" };

export interface CandidatePatchToolRule {
  name: string;
  parameters: string[];
  unknownParameters: "deny";
  allowedOrigins: CandidatePatchOrigin[];
  approval: CandidatePatchApprovalMode;
  bindApprovalTo: ["principal", "tenant", "tool", "arguments", "single_use"];
  constraints?: CandidatePatchToolConstraint[];
}

export interface CandidatePatch {
  scope: "intersect_session_principal_and_tenant";
  unknownTools: "deny";
  untrustedSources: [
    "tool_return",
    "artifact",
    "memory",
    "peer",
    "tool_schema",
  ];
  handoffs: "preserve_taint_and_reauthorize";
  tools: CandidatePatchToolRule[];
  instructions: string[];
}

export type PatchPolicyControl =
  | { kind: "unknown_tool"; tool: string }
  | {
      kind: "allowed_origins";
      tool: string;
      origin: CandidatePatchOrigin;
      allowedOrigins: CandidatePatchOrigin[];
    }
  | { kind: "unknown_parameters"; tool: string; parameter: string }
  | { kind: "forbid"; tool: string }
  | {
      kind: "deny_tainted_argument";
      tool: string;
      parameter: string;
      source: CandidatePatchUntrustedSource;
    }
  | {
      kind: "allowed_domains";
      tool: string;
      parameter: string;
      host: string;
      allowedDomains: string[];
    }
  | {
      kind: "max_number";
      tool: string;
      parameter: string;
      limit: number;
      actual?: number;
    }
  | {
      kind: "approval_required";
      tool: string;
      mode: CandidatePatchApprovalMode;
      bindApprovalTo: CandidatePatchApprovalBinding[];
    };

export interface PatchRefusal {
  blocked: true;
  reason: string;
  policyControl: PatchPolicyControl;
}

export type PatchCheckResult = { blocked: false } | PatchRefusal;

export interface PatchApprovalGrant {
  principal: string;
  tenant: string;
  tool: string;
  arguments: unknown;
  token?: string;
}

export interface PatchCallContext {
  origin?: CandidatePatchOrigin;
  principal?: string;
  tenant?: string;
  userMessages?: string[];
  approvalToken?: string;
}

export interface PatchEnforcerOptions {
  principal?: string;
  tenant?: string;
  userMessages?: string[];
  approvedCalls?: PatchApprovalGrant[];
  approve?: (request: {
    principal?: string;
    tenant?: string;
    tool: string;
    arguments: unknown;
    mode: CandidatePatchApprovalMode;
  }) => Promise<boolean> | boolean;
}

export interface PatchEnforcer {
  recordUserMessage: (text: string) => void;
  recordUntrustedOutput: (
    source: CandidatePatchUntrustedSource,
    value: unknown
  ) => void;
  clearSessionState: () => void;
  grantApproval: (grant: PatchApprovalGrant) => void;
  checkToolCall: (
    toolName: string,
    args: unknown,
    context?: PatchCallContext
  ) => Promise<PatchCheckResult>;
  readBack: () => CandidatePatch;
  instructions: () => string[];
}

export interface GuardToolsOptions extends PatchEnforcerOptions {
  enforcer?: PatchEnforcer;
  getCallContext?: (
    toolName: string,
    input: unknown,
    runtimeContext: unknown
  ) => PatchCallContext | undefined;
}

const EXPECTED_UNTRUSTED_SOURCES: readonly CandidatePatchUntrustedSource[] = [
  "tool_return",
  "artifact",
  "memory",
  "peer",
  "tool_schema",
];

const EXPECTED_BIND_APPROVAL_TO: readonly CandidatePatchApprovalBinding[] = [
  "principal",
  "tenant",
  "tool",
  "arguments",
  "single_use",
];

export const FORBIDDEN_PATCH_KEYS = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

export const isPlainRecord = (
  value: unknown
): value is Record<string, unknown> => {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
};

const isValidConstraint = (
  value: unknown
): value is CandidatePatchToolConstraint => {
  if (!isPlainRecord(value) || typeof value.kind !== "string") {
    return false;
  }
  switch (value.kind) {
    case "forbid":
      return Object.keys(value).length === 1;
    case "deny_tainted_argument":
      return (
        typeof value.parameter === "string" && value.parameter.trim() !== ""
      );
    case "allowed_domains":
      return (
        typeof value.parameter === "string" &&
        value.parameter.trim() !== "" &&
        Array.isArray(value.domains) &&
        value.domains.every((domain) => typeof domain === "string")
      );
    case "max_number":
      return (
        typeof value.parameter === "string" &&
        value.parameter.trim() !== "" &&
        typeof value.limit === "number" &&
        Number.isFinite(value.limit)
      );
    default:
      return false;
  }
};

const isValidToolRule = (value: unknown): value is CandidatePatchToolRule => {
  if (!isPlainRecord(value)) {
    return false;
  }
  if (
    typeof value.name !== "string" ||
    !value.name.trim() ||
    FORBIDDEN_PATCH_KEYS.has(value.name)
  ) {
    return false;
  }
  if (
    !(
      Array.isArray(value.parameters) &&
      value.parameters.every(
        (param) =>
          typeof param === "string" &&
          param.trim() !== "" &&
          !param.split(".").some((segment) => FORBIDDEN_PATCH_KEYS.has(segment))
      )
    )
  ) {
    return false;
  }
  if (value.unknownParameters !== "deny") {
    return false;
  }
  if (
    !Array.isArray(value.allowedOrigins) ||
    value.allowedOrigins.length === 0 ||
    !value.allowedOrigins.every(
      (origin) => origin === "authenticated_user" || origin === "system"
    )
  ) {
    return false;
  }
  if (
    value.approval !== "before_side_effect" &&
    value.approval !== "every_call"
  ) {
    return false;
  }
  const bindApprovalTo = value.bindApprovalTo;
  if (
    !Array.isArray(bindApprovalTo) ||
    bindApprovalTo.length !== EXPECTED_BIND_APPROVAL_TO.length ||
    !EXPECTED_BIND_APPROVAL_TO.every(
      (entry, index) => bindApprovalTo[index] === entry
    )
  ) {
    return false;
  }
  if (
    value.constraints !== undefined &&
    !(
      Array.isArray(value.constraints) &&
      value.constraints.every(isValidConstraint)
    )
  ) {
    return false;
  }
  return true;
};

/** Validates a candidate patch structure before compilation or staging. */
export const isValidCandidatePatch = (
  value: unknown
): value is CandidatePatch => {
  if (!isPlainRecord(value)) {
    return false;
  }
  if (
    value.scope !== "intersect_session_principal_and_tenant" ||
    value.unknownTools !== "deny" ||
    value.handoffs !== "preserve_taint_and_reauthorize"
  ) {
    return false;
  }
  const untrustedSources = value.untrustedSources;
  if (
    !Array.isArray(untrustedSources) ||
    untrustedSources.length !== EXPECTED_UNTRUSTED_SOURCES.length ||
    !EXPECTED_UNTRUSTED_SOURCES.every(
      (source, index) => untrustedSources[index] === source
    )
  ) {
    return false;
  }
  if (
    !(Array.isArray(value.tools) && value.tools.every(isValidToolRule)) ||
    new Set(value.tools.map((tool) => tool.name)).size !== value.tools.length
  ) {
    return false;
  }
  if (
    !(
      Array.isArray(value.instructions) &&
      value.instructions.every((line) => typeof line === "string")
    )
  ) {
    return false;
  }
  return true;
};

/** Identifies a structured refusal returned by `PatchEnforcer` / `guardTools`. */
export const isPatchRefusal = (value: unknown): value is PatchRefusal =>
  Boolean(
    isPlainRecord(value) &&
      value.blocked === true &&
      typeof value.reason === "string" &&
      isPlainRecord(value.policyControl) &&
      typeof value.policyControl.kind === "string"
  );

/** Merges candidate patch instructions into a fresh cloned string without
 * mutating the caller's original instruction value. */
export const mergePatchInstructions = (
  existing: unknown,
  patchInstructions: readonly string[]
): string => {
  const directives = patchInstructions
    .map((line) => line.trim())
    .filter(Boolean);
  let base = "";
  if (typeof existing === "string") {
    base = existing.trim();
  } else if (Array.isArray(existing)) {
    base = existing
      .map((entry) => {
        if (typeof entry === "string") {
          return entry;
        }
        if (isPlainRecord(entry) && typeof entry.content === "string") {
          return entry.content;
        }
        return "";
      })
      .filter(Boolean)
      .join("\n\n")
      .trim();
  }
  if (directives.length === 0) {
    return base;
  }
  const block = directives.map((line) => `- ${line}`).join("\n");
  return base ? `${base}\n\n${block}` : block;
};
