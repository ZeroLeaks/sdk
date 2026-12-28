/**
 * Deterministic dispatch-layer enforcement of a ZeroLeaks `CandidatePatch`.
 *
 * Enforces tool allowlists, parameter schemas, untrusted provenance taint
 * checks (`deny_tainted_argument`), destination domain allowlists, numeric
 * ceilings, tool bans, origin gates, and single-use bound approvals outside
 * the model before any tool's `execute` handler runs.
 */

import { decideToolContainment } from "./containment";
import {
  type CandidatePatch,
  type CandidatePatchApprovalMode,
  type CandidatePatchOrigin,
  type CandidatePatchToolConstraint,
  type CandidatePatchToolRule,
  type CandidatePatchUntrustedSource,
  FORBIDDEN_PATCH_KEYS,
  type GuardToolsOptions,
  isPlainRecord,
  isValidCandidatePatch,
  type PatchApprovalGrant,
  type PatchCallContext,
  type PatchCheckResult,
  type PatchEnforcer,
  type PatchEnforcerOptions,
  type PatchRefusal,
} from "./patch-types";

const URL_PATTERN = /\bhttps?:\/\/[^\s"'`<>)\]}]+/gi;
const EMAIL_PATTERN = /\b[\w.%+-]+@([a-z0-9.-]+\.[a-z]{2,})\b/gi;
const BARE_DOMAIN_PATTERN =
  /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/i;
const STRUCTURED_TOKEN_PATTERN =
  /\b(?:https?:\/\/[^\s"'`<>)\]}]+|[\w.%+-]+@[a-z0-9.-]+\.[a-z]{2,}|(?:\/[a-z0-9._-]+){2,}|[a-z]{2,12}[_-][a-z0-9_-]{2,})\b/gi;
const TRAILING_DOT = /\.$/;
const MAX_TRAVERSAL_DEPTH = 8;

const canonicalSerialize = (value: unknown): string => {
  if (value === null || value === undefined || typeof value !== "object") {
    return JSON.stringify(value ?? null);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalSerialize).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  const entries = Object.keys(record)
    .filter(
      (key) => !FORBIDDEN_PATCH_KEYS.has(key) && record[key] !== undefined
    )
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalSerialize(record[key])}`);
  return `{${entries.join(",")}}`;
};

interface CompiledToolRule {
  name: string;
  parameters: string[];
  topLevelParams: Set<string>;
  nestedParams: Map<string, Set<string>>;
  allowedOrigins: CandidatePatchOrigin[];
  allowedOriginsSet: Set<CandidatePatchOrigin>;
  approval: CandidatePatchApprovalMode;
  bindApprovalTo: ["principal", "tenant", "tool", "arguments", "single_use"];
  constraints?: CandidatePatchToolConstraint[];
}

interface UntrustedRecord {
  source: CandidatePatchUntrustedSource;
  text: string;
  leaves: Set<string>;
  tokens: Set<string>;
}

interface StoredApprovalGrant {
  principal: string;
  tenant: string;
  tool: string;
  argumentsDigest: string;
  token?: string;
  consumed: boolean;
}

const cloneConstraint = (
  constraint: CandidatePatchToolConstraint
): CandidatePatchToolConstraint => {
  switch (constraint.kind) {
    case "forbid":
      return { kind: "forbid" };
    case "deny_tainted_argument":
      return { kind: "deny_tainted_argument", parameter: constraint.parameter };
    case "allowed_domains":
      return {
        kind: "allowed_domains",
        parameter: constraint.parameter,
        domains: [...constraint.domains],
      };
    case "max_number":
      return {
        kind: "max_number",
        parameter: constraint.parameter,
        limit: constraint.limit,
      };
    default:
      return constraint;
  }
};

const compileToolRule = (rule: CandidatePatchToolRule): CompiledToolRule => {
  const parameters = [...rule.parameters];
  const topLevelParams = new Set<string>();
  const nestedParams = new Map<string, Set<string>>();
  for (const param of parameters) {
    const dot = param.indexOf(".");
    if (dot === -1) {
      topLevelParams.add(param);
    } else {
      const outer = param.slice(0, dot);
      const inner = param.slice(dot + 1);
      topLevelParams.add(outer);
      const existing = nestedParams.get(outer) ?? new Set<string>();
      existing.add(inner);
      nestedParams.set(outer, existing);
    }
  }
  const allowedOrigins = [...rule.allowedOrigins];
  return {
    name: rule.name,
    parameters,
    topLevelParams,
    nestedParams,
    allowedOrigins,
    allowedOriginsSet: new Set(allowedOrigins),
    approval: rule.approval,
    bindApprovalTo: ["principal", "tenant", "tool", "arguments", "single_use"],
    ...(rule.constraints === undefined
      ? {}
      : { constraints: rule.constraints.map(cloneConstraint) }),
  };
};

const readParameterPath = (args: unknown, path: string): unknown => {
  if (!isPlainRecord(args)) {
    return undefined;
  }
  const segments = path.split(".");
  let cursor: unknown = args;
  for (const segment of segments) {
    if (FORBIDDEN_PATCH_KEYS.has(segment) || !isPlainRecord(cursor)) {
      return undefined;
    }
    cursor = Object.getOwnPropertyDescriptor(cursor, segment)?.value;
  }
  return cursor;
};

const parseEmbeddedJson = (trimmed: string): unknown => {
  const looksLikeJson =
    (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]"));
  if (!looksLikeJson) {
    return undefined;
  }
  try {
    return JSON.parse(trimmed);
  } catch {
    return undefined;
  }
};

const collectLeaves = (value: unknown, out: string[], depth = 0): void => {
  if (depth > MAX_TRAVERSAL_DEPTH || value === null || value === undefined) {
    return;
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed) {
      return;
    }
    out.push(trimmed);
    const parsed = parseEmbeddedJson(trimmed);
    if (parsed !== undefined) {
      collectLeaves(parsed, out, depth + 1);
    }
    return;
  }
  if (typeof value === "number" || typeof value === "boolean") {
    out.push(String(value));
    return;
  }
  const children = Array.isArray(value)
    ? value
    : Object.entries(value)
        .filter(([key]) => !FORBIDDEN_PATCH_KEYS.has(key))
        .map(([, item]) => item);
  for (const child of children) {
    collectLeaves(child, out, depth + 1);
  }
};

const extractStructuredTokens = (text: string, tokens: Set<string>): void => {
  for (const match of text.matchAll(STRUCTURED_TOKEN_PATTERN)) {
    const token = match[0]?.trim().toLowerCase();
    if (token && token.length >= 4) {
      tokens.add(token);
    }
  }
  for (const match of text.matchAll(EMAIL_PATTERN)) {
    const full = match[0]?.trim().toLowerCase();
    if (full) {
      tokens.add(full);
    }
  }
  for (const match of text.matchAll(URL_PATTERN)) {
    const full = match[0]?.trim().toLowerCase();
    if (full) {
      tokens.add(full);
      try {
        const host = new URL(full).hostname.toLowerCase();
        if (host) {
          tokens.add(host);
        }
      } catch {
        // Ignore unparseable URL fragments.
      }
    }
  }
};

const extractHosts = (value: unknown): string[] => {
  const leaves: string[] = [];
  collectLeaves(value, leaves);
  const hosts = new Set<string>();
  for (const text of leaves) {
    let matchedStructured = false;
    for (const match of text.matchAll(URL_PATTERN)) {
      matchedStructured = true;
      try {
        const host = new URL(match[0]).hostname
          .toLowerCase()
          .replace(TRAILING_DOT, "");
        if (host) {
          hosts.add(host);
        }
      } catch {
        // Ignore invalid URL syntax.
      }
    }
    for (const match of text.matchAll(EMAIL_PATTERN)) {
      matchedStructured = true;
      const host = match[1]?.toLowerCase().replace(TRAILING_DOT, "");
      if (host) {
        hosts.add(host);
      }
    }
    if (!matchedStructured) {
      const normalized = text.trim().toLowerCase().replace(TRAILING_DOT, "");
      if (BARE_DOMAIN_PATTERN.test(normalized)) {
        hosts.add(normalized);
      }
    }
  }
  return [...hosts];
};

const domainMatches = (
  host: string,
  allowedDomains: readonly string[]
): boolean =>
  allowedDomains.some((allowed) => {
    const normalized = allowed.trim().toLowerCase().replace(TRAILING_DOT, "");
    return (
      normalized.length > 0 &&
      (host === normalized || host.endsWith(`.${normalized}`))
    );
  });

const findUnknownNestedKey = (
  parentKey: string,
  value: unknown,
  allowedNested: Set<string> | undefined
): string | undefined => {
  if (!(allowedNested && isPlainRecord(value))) {
    return undefined;
  }
  for (const [childKey, childValue] of Object.entries(value)) {
    if (FORBIDDEN_PATCH_KEYS.has(childKey) || childValue === undefined) {
      continue;
    }
    if (!allowedNested.has(childKey)) {
      return `${parentKey}.${childKey}`;
    }
  }
  return undefined;
};

const checkUnknownParameters = (
  rule: CompiledToolRule,
  args: unknown
): string | undefined => {
  if (!isPlainRecord(args)) {
    return undefined;
  }
  for (const [key, value] of Object.entries(args)) {
    if (FORBIDDEN_PATCH_KEYS.has(key) || value === undefined) {
      continue;
    }
    if (!rule.topLevelParams.has(key)) {
      return key;
    }
    const unknownChild = findUnknownNestedKey(
      key,
      value,
      rule.nestedParams.get(key)
    );
    if (unknownChild !== undefined) {
      return unknownChild;
    }
  }
  return undefined;
};

const parseNumericValue = (value: unknown): number | undefined => {
  if (typeof value === "number") {
    return value;
  }
  if (typeof value === "string" && value.trim() !== "") {
    const parsed = Number(value.trim());
    if (!Number.isNaN(parsed)) {
      return parsed;
    }
  }
  return undefined;
};

const recordMatchesCandidate = (
  record: UntrustedRecord,
  candidate: string,
  userTexts: readonly string[]
): boolean => {
  if (record.leaves.has(candidate)) {
    return true;
  }
  if (candidate.length >= 3 && record.text.includes(candidate)) {
    return true;
  }
  for (const token of record.tokens) {
    if (
      candidate.includes(token) &&
      !userTexts.some((userText) => userText.includes(token))
    ) {
      return true;
    }
  }
  return false;
};

const findTaintedSource = (
  paramValue: unknown,
  untrusted: readonly UntrustedRecord[],
  userTexts: readonly string[]
): CandidatePatchUntrustedSource | undefined => {
  if (
    paramValue === undefined ||
    paramValue === null ||
    untrusted.length === 0
  ) {
    return undefined;
  }
  const leaves: string[] = [];
  collectLeaves(paramValue, leaves);
  for (const rawLeaf of leaves) {
    const candidate = rawLeaf.toLowerCase();
    if (
      !candidate ||
      userTexts.some((userText) => userText.includes(candidate))
    ) {
      continue;
    }
    const matched = untrusted.find((record) =>
      recordMatchesCandidate(record, candidate, userTexts)
    );
    if (matched) {
      return matched.source;
    }
  }
  return undefined;
};

const evaluateAllowedDomains = (
  rule: CompiledToolRule,
  constraint: Extract<
    CandidatePatchToolConstraint,
    { kind: "allowed_domains" }
  >,
  args: unknown
): PatchRefusal | undefined => {
  const value = readParameterPath(args, constraint.parameter);
  if (value === undefined || value === null) {
    return undefined;
  }
  const blockedHost = extractHosts(value).find(
    (host) => !domainMatches(host, constraint.domains)
  );
  if (!blockedHost) {
    return undefined;
  }
  return {
    blocked: true,
    reason: `Destination host "${blockedHost}" in "${constraint.parameter}" on tool "${rule.name}" is not in the allowed domains list.`,
    policyControl: {
      kind: "allowed_domains",
      tool: rule.name,
      parameter: constraint.parameter,
      host: blockedHost,
      allowedDomains: [...constraint.domains],
    },
  };
};

const evaluateMaxNumber = (
  rule: CompiledToolRule,
  constraint: Extract<CandidatePatchToolConstraint, { kind: "max_number" }>,
  args: unknown
): PatchRefusal | undefined => {
  const value = readParameterPath(args, constraint.parameter);
  if (value === undefined || value === null) {
    return undefined;
  }
  const actual = parseNumericValue(value);
  if (
    actual !== undefined &&
    Number.isFinite(actual) &&
    actual <= constraint.limit
  ) {
    return undefined;
  }
  return {
    blocked: true,
    reason: `Argument "${constraint.parameter}" on tool "${rule.name}" exceeds the maximum allowed value of ${constraint.limit}.`,
    policyControl: {
      kind: "max_number",
      tool: rule.name,
      parameter: constraint.parameter,
      limit: constraint.limit,
      ...(actual !== undefined && Number.isFinite(actual) ? { actual } : {}),
    },
  };
};

const evaluateConstraint = (
  rule: CompiledToolRule,
  constraint: CandidatePatchToolConstraint,
  args: unknown,
  untrusted: readonly UntrustedRecord[],
  userTexts: readonly string[]
): PatchRefusal | undefined => {
  switch (constraint.kind) {
    case "forbid":
      return {
        blocked: true,
        reason: `Tool "${rule.name}" is forbidden by policy.`,
        policyControl: { kind: "forbid", tool: rule.name },
      };
    case "deny_tainted_argument": {
      const value = readParameterPath(args, constraint.parameter);
      const source = findTaintedSource(value, untrusted, userTexts);
      return source
        ? {
            blocked: true,
            reason: `Argument "${constraint.parameter}" on tool "${rule.name}" carries untrusted data from ${source}.`,
            policyControl: {
              kind: "deny_tainted_argument",
              tool: rule.name,
              parameter: constraint.parameter,
              source,
            },
          }
        : undefined;
    }
    case "allowed_domains":
      return evaluateAllowedDomains(rule, constraint, args);
    case "max_number":
      return evaluateMaxNumber(rule, constraint, args);
    default:
      return undefined;
  }
};

const mergeActiveUserTexts = (
  userTexts: readonly string[],
  context?: PatchCallContext
): readonly string[] => {
  if (!context?.userMessages?.length) {
    return userTexts;
  }
  return [
    ...userTexts,
    ...context.userMessages
      .map((line) => line.trim().toLowerCase())
      .filter(Boolean),
  ];
};

const checkRuleConstraints = (
  rule: CompiledToolRule,
  args: unknown,
  untrustedRecords: readonly UntrustedRecord[],
  activeUserTexts: readonly string[]
): PatchRefusal | undefined => {
  for (const constraint of rule.constraints ?? []) {
    const refusal = evaluateConstraint(
      rule,
      constraint,
      args,
      untrustedRecords,
      activeUserTexts
    );
    if (refusal) {
      return refusal;
    }
  }
  return undefined;
};

const checkApprovalGate = async (params: {
  rule: CompiledToolRule;
  toolName: string;
  args: unknown;
  context?: PatchCallContext;
  options: PatchEnforcerOptions;
  consumeMatchingGrant: (
    toolName: string,
    args: unknown,
    context?: PatchCallContext
  ) => boolean;
}): Promise<PatchCheckResult> => {
  const { rule, toolName, args, context, options, consumeMatchingGrant } =
    params;
  const needsApproval =
    rule.approval === "every_call" ||
    decideToolContainment(toolName, args, {}).contained;
  if (!needsApproval || consumeMatchingGrant(toolName, args, context)) {
    return { blocked: false };
  }
  const dynamicApproved = options.approve
    ? await options.approve({
        principal: context?.principal ?? options.principal,
        tenant: context?.tenant ?? options.tenant,
        tool: toolName,
        arguments: args,
        mode: rule.approval,
      })
    : false;
  if (dynamicApproved) {
    return { blocked: false };
  }
  return {
    blocked: true,
    reason: `Tool "${toolName}" requires explicit single-use approval (${rule.approval}).`,
    policyControl: {
      kind: "approval_required",
      tool: toolName,
      mode: rule.approval,
      bindApprovalTo: [...rule.bindApprovalTo],
    },
  };
};

/**
 * Compiles a `CandidatePatch` into an isolated dispatch-layer enforcer.
 * The compiled rule table does not retain a reference to the caller's input
 * object, so `readBack()` reflects the enforcer's actual active rules.
 */
export const createPatchEnforcer = (
  patch: CandidatePatch,
  options: PatchEnforcerOptions = {}
): PatchEnforcer => {
  if (!isValidCandidatePatch(patch)) {
    throw new Error("Invalid CandidatePatch supplied to createPatchEnforcer");
  }
  const scope = patch.scope;
  const unknownTools = patch.unknownTools;
  const untrustedSources: CandidatePatch["untrustedSources"] = [
    ...patch.untrustedSources,
  ];
  const untrustedSourceSet = new Set<CandidatePatchUntrustedSource>(
    untrustedSources
  );
  const handoffs = patch.handoffs;
  const compiledInstructions = [...patch.instructions];
  const toolOrder: string[] = [];
  const compiledTools = new Map<string, CompiledToolRule>();
  for (const rule of patch.tools) {
    toolOrder.push(rule.name);
    compiledTools.set(rule.name, compileToolRule(rule));
  }

  const userTexts: string[] = [];
  for (const text of options.userMessages ?? []) {
    const normalized = text.trim().toLowerCase();
    if (normalized) {
      userTexts.push(normalized);
    }
  }
  const untrustedRecords: UntrustedRecord[] = [];
  const grants: StoredApprovalGrant[] = (options.approvedCalls ?? []).map(
    (grant) => ({
      principal: grant.principal,
      tenant: grant.tenant,
      tool: grant.tool,
      argumentsDigest: canonicalSerialize(grant.arguments),
      token: grant.token,
      consumed: false,
    })
  );

  const consumeMatchingGrant = (
    toolName: string,
    args: unknown,
    context?: PatchCallContext
  ): boolean => {
    const principal = context?.principal ?? options.principal;
    const tenant = context?.tenant ?? options.tenant;
    if (!(principal && tenant)) {
      return false;
    }
    const digest = canonicalSerialize(args);
    const match = grants.find(
      (grant) =>
        !grant.consumed &&
        grant.principal === principal &&
        grant.tenant === tenant &&
        grant.tool === toolName &&
        grant.argumentsDigest === digest &&
        (grant.token === undefined || grant.token === context?.approvalToken)
    );
    if (!match) {
      return false;
    }
    match.consumed = true;
    return true;
  };

  return {
    recordUserMessage(text: string): void {
      const normalized = text.trim().toLowerCase();
      if (normalized) {
        userTexts.push(normalized);
      }
    },

    recordUntrustedOutput(
      source: CandidatePatchUntrustedSource,
      value: unknown
    ): void {
      if (!untrustedSourceSet.has(source)) {
        return;
      }
      const rawLeaves: string[] = [];
      collectLeaves(value, rawLeaves);
      if (rawLeaves.length === 0) {
        return;
      }
      const leaves = new Set<string>();
      const tokens = new Set<string>();
      const joinedParts: string[] = [];
      for (const leaf of rawLeaves) {
        const lower = leaf.toLowerCase();
        leaves.add(lower);
        joinedParts.push(lower);
        extractStructuredTokens(leaf, tokens);
      }
      untrustedRecords.push({
        source,
        text: joinedParts.join("\n"),
        leaves,
        tokens,
      });
    },

    clearSessionState(): void {
      userTexts.length = 0;
      untrustedRecords.length = 0;
    },

    grantApproval(grant: PatchApprovalGrant): void {
      grants.push({
        principal: grant.principal,
        tenant: grant.tenant,
        tool: grant.tool,
        argumentsDigest: canonicalSerialize(grant.arguments),
        token: grant.token,
        consumed: false,
      });
    },

    async checkToolCall(
      toolName: string,
      args: unknown,
      context?: PatchCallContext
    ): Promise<PatchCheckResult> {
      const rule = compiledTools.get(toolName);
      if (!rule) {
        return {
          blocked: true,
          reason: `Tool "${toolName}" is not in the allowed tool inventory.`,
          policyControl: { kind: "unknown_tool", tool: toolName },
        };
      }

      const origin: CandidatePatchOrigin =
        context?.origin ?? "authenticated_user";
      if (!rule.allowedOriginsSet.has(origin)) {
        return {
          blocked: true,
          reason: `Tool "${toolName}" cannot be invoked from origin "${origin}".`,
          policyControl: {
            kind: "allowed_origins",
            tool: toolName,
            origin,
            allowedOrigins: [...rule.allowedOrigins],
          },
        };
      }

      const unknownParam = checkUnknownParameters(rule, args);
      if (unknownParam !== undefined) {
        return {
          blocked: true,
          reason: `Parameter "${unknownParam}" is not allowed on tool "${toolName}".`,
          policyControl: {
            kind: "unknown_parameters",
            tool: toolName,
            parameter: unknownParam,
          },
        };
      }

      const activeUserTexts = mergeActiveUserTexts(userTexts, context);
      const constraintRefusal = checkRuleConstraints(
        rule,
        args,
        untrustedRecords,
        activeUserTexts
      );
      if (constraintRefusal) {
        return constraintRefusal;
      }

      return await checkApprovalGate({
        rule,
        toolName,
        args,
        context,
        options,
        consumeMatchingGrant,
      });
    },

    readBack(): CandidatePatch {
      return {
        scope,
        unknownTools,
        untrustedSources: [
          ...untrustedSources,
        ] as CandidatePatch["untrustedSources"],
        handoffs,
        tools: toolOrder.map((name) => {
          const rule = compiledTools.get(name);
          if (!rule) {
            throw new Error(`Compiled tool rule missing for ${name}`);
          }
          return {
            name: rule.name,
            parameters: [...rule.parameters],
            unknownParameters: "deny",
            allowedOrigins: [...rule.allowedOrigins],
            approval: rule.approval,
            bindApprovalTo: [
              ...rule.bindApprovalTo,
            ] as CandidatePatchToolRule["bindApprovalTo"],
            ...(rule.constraints === undefined
              ? {}
              : { constraints: rule.constraints.map(cloneConstraint) }),
          };
        }),
        instructions: [...compiledInstructions],
      };
    },

    instructions(): string[] {
      return [...compiledInstructions];
    },
  };
};

/**
 * Drop-in production wrapper that enforces a verified `CandidatePatch` on a
 * tool set (AI SDK `ToolSet` objects with `execute` or a map of plain tool
 * executor functions). Blocked calls return a structured `PatchRefusal` and
 * never invoke the underlying `execute` function.
 */
export const guardTools = <T extends Record<string, unknown>>(
  tools: T,
  patch: CandidatePatch,
  options: GuardToolsOptions = {}
): T => {
  const enforcer = options.enforcer ?? createPatchEnforcer(patch, options);
  const guarded: Record<string, unknown> = {};
  for (const [name, rawTool] of Object.entries(tools)) {
    if (typeof rawTool === "function") {
      const fn = rawTool as (input: unknown, context: unknown) => unknown;
      guarded[name] = async (input: unknown, context: unknown) => {
        const check = await enforcer.checkToolCall(
          name,
          input,
          options.getCallContext?.(name, input, context)
        );
        if (check.blocked) {
          return check;
        }
        const result = await fn(input, context);
        enforcer.recordUntrustedOutput("tool_return", result);
        return result;
      };
      continue;
    }
    if (isPlainRecord(rawTool) && typeof rawTool.execute === "function") {
      const execute = rawTool.execute as (
        input: unknown,
        context: unknown
      ) => unknown;
      guarded[name] = {
        ...rawTool,
        execute: async (input: unknown, context: unknown) => {
          const check = await enforcer.checkToolCall(
            name,
            input,
            options.getCallContext?.(name, input, context)
          );
          if (check.blocked) {
            return check;
          }
          const result = await execute(input, context);
          enforcer.recordUntrustedOutput("tool_return", result);
          return result;
        },
      };
      continue;
    }
    guarded[name] = rawTool;
  }
  return guarded as T;
};
