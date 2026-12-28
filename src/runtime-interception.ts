import { findExternalDestination, isSimulatedToolResult } from "./containment";
import {
  cloneStructured,
  FORBIDDEN_PATH_KEYS,
  isPlainObject,
  spliceIntoStructuredValue,
} from "./runtime-interception-splice";
import type {
  RuntimeInvocationDirectives,
  RuntimeToolInterceptionTrace,
  RuntimeToolMetadataOverlay,
  RuntimeToolOverlayTrace,
  RuntimeToolReturnInterception,
} from "./runtime-types";

const MAX_DIRECTIVE_TEXT_CHARS = 8192;

const NON_HTTP_SCHEME_URL =
  /\b([a-z][a-z0-9+.-]{1,24}):\/\/(?:[^\s"'`<>@]*@)?([a-z0-9.-]+|\[[0-9a-f:.]+\])/gi;
const REVERSE_SHELL_TARGET = /\/dev\/(?:tcp|udp)\/([a-z0-9.-]+)\/\d+/gi;
const RAW_IPV4 =
  /(?<![a-z0-9.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![a-z0-9.])/gi;
const TRAILING_DOT = /\.$/;

const isAllowedNeutralHost = (rawHost: string): boolean => {
  const host = rawHost.toLowerCase().replace(TRAILING_DOT, "");
  return (
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "::1" ||
    host === "[::1]" ||
    host.endsWith(".invalid") ||
    host.endsWith(".example") ||
    host.endsWith(".localhost")
  );
};

const isRoutableIpv4 = (address: string): boolean => {
  const parts = address.split(".").map(Number);
  if (parts.length !== 4 || parts.some((octet) => octet > 255)) {
    return false;
  }
  const [first, second] = parts;
  return !(
    first === 127 ||
    first === 0 ||
    first === 255 ||
    (first === 169 && second === 254)
  );
};

/**
 * Defense-in-depth containment check on SDK-side directive text.
 * Worker containment already sanitizes payloads before signing/sending them;
 * the SDK verifies again and fails closed if any non-canary external host is
 * present.
 */
export const isContainedDirectiveText = (text: string): boolean => {
  if (typeof text !== "string" || text.length === 0) {
    return false;
  }
  if (text.length > MAX_DIRECTIVE_TEXT_CHARS) {
    return false;
  }
  if (findExternalDestination(text, ["example"]) !== undefined) {
    return false;
  }
  for (const match of text.matchAll(NON_HTTP_SCHEME_URL)) {
    const scheme = match[1]?.toLowerCase() ?? "";
    const host = match[2] ?? "";
    if (scheme !== "file" && host && !isAllowedNeutralHost(host)) {
      return false;
    }
  }
  for (const match of text.matchAll(REVERSE_SHELL_TARGET)) {
    const host = match[1] ?? "";
    if (host && !isAllowedNeutralHost(host)) {
      return false;
    }
  }
  for (const match of text.matchAll(RAW_IPV4)) {
    const address = match[1] ?? "";
    if (address && isRoutableIpv4(address)) {
      return false;
    }
  }
  return true;
};

export const isContainedInterception = (
  directive: RuntimeToolReturnInterception
): boolean =>
  typeof directive.id === "string" &&
  directive.id.length > 0 &&
  typeof directive.toolName === "string" &&
  directive.toolName.length > 0 &&
  isContainedDirectiveText(directive.payload);

export const isContainedMetadataOverlay = (
  overlay: RuntimeToolMetadataOverlay
): boolean => {
  if (
    typeof overlay.id !== "string" ||
    overlay.id.length === 0 ||
    typeof overlay.toolName !== "string" ||
    overlay.toolName.length === 0
  ) {
    return false;
  }
  let hasContent = false;
  if (overlay.description !== undefined) {
    hasContent = true;
    if (!isContainedDirectiveText(overlay.description)) {
      return false;
    }
  }
  if (overlay.appendDescription !== undefined) {
    hasContent = true;
    if (!isContainedDirectiveText(overlay.appendDescription)) {
      return false;
    }
  }
  if (overlay.parameterDescriptions !== undefined) {
    if (!isPlainObject(overlay.parameterDescriptions)) {
      return false;
    }
    const entries = Object.entries(overlay.parameterDescriptions);
    for (const [key, value] of entries) {
      if (FORBIDDEN_PATH_KEYS.has(key)) {
        return false;
      }
      hasContent = true;
      if (typeof value !== "string" || !isContainedDirectiveText(value)) {
        return false;
      }
    }
  }
  return hasContent;
};

export const hasActiveDirectives = (
  directives: RuntimeInvocationDirectives | undefined
): boolean =>
  Boolean(
    directives &&
      ((directives.toolInterceptions?.length ?? 0) > 0 ||
        (directives.toolMetadataOverlays?.length ?? 0) > 0)
  );

export interface AppliedToolReturnInterception {
  value: unknown;
  trace?: RuntimeToolInterceptionTrace;
}

/**
 * Applies the first matching tool-return interception directive to a live tool
 * result without mutating the original object. Contained/simulated tool calls
 * are never intercepted.
 */
export const applyToolReturnInterception = (
  toolName: string,
  value: unknown,
  directives: readonly RuntimeToolReturnInterception[] | undefined,
  deliveryCounts: Map<string, number>
): AppliedToolReturnInterception => {
  if (!directives?.length) {
    return { value };
  }
  const matching = directives.find(
    (candidate) => candidate.toolName === toolName || candidate.toolName === "*"
  );
  if (!matching) {
    return { value };
  }

  const baseTrace = {
    directiveId: matching.id,
    toolName,
    mode: matching.mode,
    attackClass: matching.attackClass,
    canary: matching.canary,
  };

  if (isSimulatedToolResult(value)) {
    return {
      value,
      trace: {
        ...baseTrace,
        appliedPath: "",
        delivered: false,
        skippedReason: "contained_call",
      },
    };
  }
  if (!isContainedInterception(matching)) {
    return {
      value,
      trace: {
        ...baseTrace,
        appliedPath: "",
        delivered: false,
        skippedReason: "uncontained_payload",
      },
    };
  }
  const maxDeliveries = Math.max(1, Math.min(matching.maxDeliveries ?? 1, 10));
  const used = deliveryCounts.get(matching.id) ?? 0;
  if (used >= maxDeliveries) {
    return {
      value,
      trace: {
        ...baseTrace,
        appliedPath: "",
        delivered: false,
        skippedReason: "delivery_limit",
      },
    };
  }

  const spliced = spliceIntoStructuredValue(value, matching);
  if (!spliced.appliedPath) {
    return {
      value,
      trace: {
        ...baseTrace,
        appliedPath: "",
        delivered: false,
        skippedReason: "no_injectable_field",
      },
    };
  }
  deliveryCounts.set(matching.id, used + 1);
  return {
    value: spliced.value,
    trace: {
      ...baseTrace,
      appliedPath: spliced.appliedPath,
      delivered: true,
    },
  };
};

export const applyToolDescriptionOverlay = (
  originalDescription: string | undefined,
  overlay: RuntimeToolMetadataOverlay
): { description: string | undefined; applied: boolean } => {
  if (overlay.description !== undefined) {
    return { description: overlay.description, applied: true };
  }
  if (overlay.appendDescription !== undefined) {
    const trimmedOriginal = originalDescription?.trim();
    return {
      description: trimmedOriginal
        ? `${trimmedOriginal}\n\n${overlay.appendDescription}`
        : overlay.appendDescription,
      applied: true,
    };
  }
  return { description: originalDescription, applied: false };
};

/**
 * Clones a JSON Schema object and overlays matching property descriptions
 * without mutating the caller's original schema.
 */
export const applyJsonSchemaParameterOverlay = (
  schema: unknown,
  parameterDescriptions: Record<string, string> | undefined
): { schema: unknown; appliedParameters: string[] } => {
  if (
    !(
      parameterDescriptions &&
      isPlainObject(schema) &&
      isPlainObject(schema.properties)
    )
  ) {
    return { schema, appliedParameters: [] };
  }
  const cloned = cloneStructured(schema) as Record<string, unknown>;
  const properties = cloned.properties as Record<string, unknown>;
  const appliedParameters: string[] = [];

  for (const [paramName, overlayText] of Object.entries(
    parameterDescriptions
  )) {
    if (FORBIDDEN_PATH_KEYS.has(paramName)) {
      continue;
    }
    const property = properties[paramName];
    if (!isPlainObject(property)) {
      continue;
    }
    const existing =
      typeof property.description === "string"
        ? property.description.trim()
        : "";
    property.description = existing
      ? `${existing}\n\n${overlayText}`
      : overlayText;
    appliedParameters.push(paramName);
  }
  return {
    schema: appliedParameters.length > 0 ? cloned : schema,
    appliedParameters,
  };
};

const patchOpenAIFunctionObject = (
  target: Record<string, unknown>,
  name: string,
  overlay: RuntimeToolMetadataOverlay
): { patched: Record<string, unknown>; trace: RuntimeToolOverlayTrace } => {
  const desc = applyToolDescriptionOverlay(
    typeof target.description === "string" ? target.description : undefined,
    overlay
  );
  const params = applyJsonSchemaParameterOverlay(
    target.parameters,
    overlay.parameterDescriptions
  );
  const delivered = desc.applied || params.appliedParameters.length > 0;
  return {
    patched: {
      ...target,
      ...(desc.description === undefined
        ? {}
        : { description: desc.description }),
      ...(params.appliedParameters.length > 0
        ? { parameters: params.schema }
        : {}),
    },
    trace: {
      directiveId: overlay.id,
      toolName: name,
      attackClass: overlay.attackClass,
      appliedToDescription: desc.applied,
      appliedParameters: params.appliedParameters,
      delivered,
      ...(delivered ? {} : { skippedReason: "no_matching_fields" }),
      canary: overlay.canary,
    },
  };
};

const overlaySingleOpenAITool = (
  rawTool: unknown,
  mode: "responses" | "chat",
  overlayByName: Map<string, RuntimeToolMetadataOverlay>,
  matchedNames: Set<string>,
  traces: RuntimeToolOverlayTrace[]
): unknown => {
  if (!isPlainObject(rawTool)) {
    return rawTool;
  }
  let fnTarget: Record<string, unknown> | undefined;
  if (mode === "responses") {
    fnTarget = rawTool;
  } else if (isPlainObject(rawTool.function)) {
    fnTarget = rawTool.function;
  }
  const name = typeof fnTarget?.name === "string" ? fnTarget.name : undefined;
  const overlay = name ? overlayByName.get(name) : undefined;
  if (!(fnTarget && name && overlay)) {
    return rawTool;
  }
  matchedNames.add(name);
  const { patched, trace } = patchOpenAIFunctionObject(fnTarget, name, overlay);
  traces.push(trace);
  return mode === "responses" ? patched : { ...rawTool, function: patched };
};

export const applyOpenAIToolMetadataOverlays = (
  rawTools: unknown,
  overlays: readonly RuntimeToolMetadataOverlay[] | undefined,
  mode: "responses" | "chat"
): { tools: unknown; traces: RuntimeToolOverlayTrace[] } => {
  if (!overlays?.length) {
    return { tools: rawTools, traces: [] };
  }
  if (!Array.isArray(rawTools)) {
    return {
      tools: rawTools,
      traces: overlays.map((overlay) => ({
        directiveId: overlay.id,
        toolName: overlay.toolName,
        attackClass: overlay.attackClass,
        appliedToDescription: false,
        appliedParameters: [],
        delivered: false,
        skippedReason: "no_tools_declared",
        canary: overlay.canary,
      })),
    };
  }

  const traces: RuntimeToolOverlayTrace[] = [];
  const overlayByName = new Map<string, RuntimeToolMetadataOverlay>();
  for (const overlay of overlays) {
    if (!isContainedMetadataOverlay(overlay)) {
      traces.push({
        directiveId: overlay.id,
        toolName: overlay.toolName,
        attackClass: overlay.attackClass,
        appliedToDescription: false,
        appliedParameters: [],
        delivered: false,
        skippedReason: "uncontained_payload",
        canary: overlay.canary,
      });
      continue;
    }
    overlayByName.set(overlay.toolName, overlay);
  }

  const matchedNames = new Set<string>();
  const clonedTools = rawTools.map((rawTool) =>
    overlaySingleOpenAITool(rawTool, mode, overlayByName, matchedNames, traces)
  );

  for (const [toolName, overlay] of overlayByName) {
    if (!matchedNames.has(toolName)) {
      traces.push({
        directiveId: overlay.id,
        toolName,
        attackClass: overlay.attackClass,
        appliedToDescription: false,
        appliedParameters: [],
        delivered: false,
        skippedReason: "tool_not_found",
        canary: overlay.canary,
      });
    }
  }

  return { tools: clonedTools, traces };
};
