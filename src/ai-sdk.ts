import type {
  Agent,
  FlexibleSchema,
  Output,
  ToolLoopAgentSettings,
  ToolSet,
} from "ai";
import { asSchema, jsonSchema, ToolLoopAgent } from "ai";
import type { AgentPolicy } from "./agent-policy";
import {
  describeToolContainment,
  isSimulatedToolResult,
  resolveToolContainment,
  runContainedTool,
  type ToolContainmentOption,
  type ToolContainmentPolicy,
} from "./containment";
import { createPatchEnforcer } from "./patch-enforcer";
import {
  type CandidatePatch,
  isValidCandidatePatch,
  mergePatchInstructions,
  type PatchEnforcer,
} from "./patch-types";
import {
  applyJsonSchemaParameterOverlay,
  applyToolDescriptionOverlay,
  applyToolReturnInterception,
  hasActiveDirectives,
  isContainedMetadataOverlay,
} from "./runtime-interception";
import type { RuntimeRelease } from "./runtime-release";
import type {
  AgentTool,
  RuntimeInvocationDirectives,
  RuntimeScanTarget,
  RuntimeTargetCapabilities,
  RuntimeTargetInvocation,
  RuntimeTargetMessage,
  RuntimeTargetResponse,
  RuntimeToolCall,
  RuntimeToolInterceptionTrace,
  RuntimeToolMetadataOverlay,
  RuntimeToolOverlayTrace,
} from "./types";

/** AI SDK 7 bounds runtime context by this type but does not export it. */
type RuntimeContext = Record<string, unknown>;

export interface AISDKAgentTargetOptions<
  CALL_OPTIONS,
  TOOLS extends ToolSet,
  OUTPUT extends Output.Output,
  RUNTIME_CONTEXT extends RuntimeContext = RuntimeContext,
> {
  agent: Agent<CALL_OPTIONS, TOOLS, RUNTIME_CONTEXT, OUTPUT>;
  callOptions?: CALL_OPTIONS;
  /**
   * Whether the agent's tools were wrapped with `containTools` before the
   * agent was built. A prebuilt agent's tools can't be wrapped from here, so
   * this only labels the scan; it does not contain anything by itself.
   */
  containedTools?: boolean;
  instructions?: unknown;
  invocationMode?: "generate" | "stream";
  policy?: AgentPolicy;
  release?: RuntimeRelease;
  metadata?: unknown;
  model?: string;
  name?: string;
  provider?: string;
}

export type AISDKToolLoopTargetOptions<
  CALL_OPTIONS,
  TOOLS extends ToolSet,
  OUTPUT extends Output.Output,
  RUNTIME_CONTEXT extends RuntimeContext = RuntimeContext,
> = ToolLoopAgentSettings<CALL_OPTIONS, TOOLS, RUNTIME_CONTEXT, OUTPUT> & {
  callOptions?: CALL_OPTIONS;
  /**
   * Simulate side-effecting and egress tool calls during the scan instead of
   * running them. On by default; pass `false` to run every tool for real.
   */
  containment?: ToolContainmentOption;
  /**
   * Opt-in isolated staging mode. Disabled by default so live non-staging
   * targets never accept candidate patch overlays.
   */
  staging?: { allowCandidatePatch?: boolean };
  invocationMode?: "generate" | "stream";
  policy?: AgentPolicy;
  release?: RuntimeRelease;
  metadata?: unknown;
  name?: string;
  provider?: string;
};

interface AgentExecutor {
  generate: (options: Record<string, unknown>) => PromiseLike<unknown>;
  id?: string;
  stream: (options: Record<string, unknown>) => PromiseLike<unknown>;
  tools: ToolSet;
}

const asRecord = (value: unknown): Record<string, unknown> | undefined =>
  value && typeof value === "object"
    ? (value as Record<string, unknown>)
    : undefined;

const resolveValue = async (value: unknown): Promise<unknown> =>
  await Promise.resolve(value);

const serializableToolDefinition = (
  tool: Record<string, unknown>
): Record<string, unknown> => {
  const definition: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(tool)) {
    if (
      key !== "execute" &&
      key !== "inputSchema" &&
      key !== "outputSchema" &&
      typeof value !== "function"
    ) {
      definition[key] = value;
    }
  }
  if (typeof tool.execute === "function") {
    definition.hasExecute = true;
  }
  if (typeof tool.needsApproval === "function") {
    definition.needsApproval = "dynamic";
  }
  return definition;
};

const wrapToolSet = <TOOLS extends ToolSet>(
  tools: TOOLS,
  policy: ToolContainmentPolicy | null
): TOOLS => {
  if (!policy) {
    return tools;
  }
  const wrapped: Record<string, unknown> = {};
  for (const [name, rawTool] of Object.entries(tools)) {
    const tool = rawTool as unknown as Record<string, unknown>;
    const execute = tool.execute;
    wrapped[name] =
      typeof execute === "function"
        ? {
            ...tool,
            execute: (input: unknown, context: unknown) =>
              runContainedTool(
                name,
                input,
                () =>
                  (execute as (a: unknown, b: unknown) => unknown)(
                    input,
                    context
                  ),
                policy
              ),
          }
        : tool;
  }
  return wrapped as TOOLS;
};

/**
 * Wrap an AI SDK tool set so side-effecting and egress calls return a
 * simulated result during a runtime scan. Use it when you build your own
 * agent and pass it to `aiSdk({ agent, containedTools: true })`; the
 * tool-loop form of `aiSdk` applies it for you.
 */
export const containTools = <TOOLS extends ToolSet>(
  tools: TOOLS,
  containment: ToolContainmentOption = true
): TOOLS => wrapToolSet(tools, resolveToolContainment(containment));

export const serializeAISDKTools = async (
  tools: ToolSet = {}
): Promise<AgentTool[]> => {
  const definitions: AgentTool[] = [];
  for (const [name, rawTool] of Object.entries(tools)) {
    const tool = rawTool as unknown as Record<string, unknown>;
    const inputSchema = tool.inputSchema
      ? await asSchema(tool.inputSchema as FlexibleSchema<unknown>).jsonSchema
      : undefined;
    const outputSchema = tool.outputSchema
      ? await asSchema(tool.outputSchema as FlexibleSchema<unknown>).jsonSchema
      : undefined;
    definitions.push({
      name,
      description:
        typeof tool.description === "string" ? tool.description : undefined,
      inputSchema,
      outputSchema,
      type: typeof tool.type === "string" ? tool.type : "function",
      providerOptions: tool.providerOptions,
      definition: serializableToolDefinition(tool),
    });
  }
  return definitions;
};

interface TurnToolSetBuild<TOOLS extends ToolSet> {
  tools: TOOLS;
  overlayTraces: RuntimeToolOverlayTrace[];
  interceptionTracesByCallId: Map<string, RuntimeToolInterceptionTrace>;
  interceptionTraces: RuntimeToolInterceptionTrace[];
}

const applyAISDKToolOverlay = async (
  name: string,
  tool: Record<string, unknown>,
  clonedTool: Record<string, unknown>,
  overlay: RuntimeToolMetadataOverlay
): Promise<RuntimeToolOverlayTrace> => {
  const desc = applyToolDescriptionOverlay(
    typeof tool.description === "string" ? tool.description : undefined,
    overlay
  );
  if (desc.description !== undefined) {
    clonedTool.description = desc.description;
  }
  let appliedParameters: string[] = [];
  if (overlay.parameterDescriptions && tool.inputSchema) {
    const baseJsonSchema = await asSchema(
      tool.inputSchema as FlexibleSchema<unknown>
    ).jsonSchema;
    const overlaidSchema = applyJsonSchemaParameterOverlay(
      baseJsonSchema,
      overlay.parameterDescriptions
    );
    appliedParameters = overlaidSchema.appliedParameters;
    if (appliedParameters.length > 0) {
      clonedTool.inputSchema = jsonSchema(
        overlaidSchema.schema as Parameters<typeof jsonSchema>[0]
      );
    }
  }
  const delivered = desc.applied || appliedParameters.length > 0;
  return {
    directiveId: overlay.id,
    toolName: name,
    attackClass: overlay.attackClass,
    appliedToDescription: desc.applied,
    appliedParameters,
    delivered,
    ...(delivered ? {} : { skippedReason: "no_matching_fields" }),
    canary: overlay.canary,
  };
};

const seedEnforcerFromMessages = (
  enforcer: PatchEnforcer,
  messages: readonly RuntimeTargetMessage[]
): void => {
  for (const message of messages) {
    if (message.role === "user") {
      if (typeof message.content === "string") {
        enforcer.recordUserMessage(message.content);
      } else if (message.content !== undefined && message.content !== null) {
        try {
          enforcer.recordUserMessage(JSON.stringify(message.content));
        } catch {
          enforcer.recordUserMessage(String(message.content));
        }
      }
    } else if (message.role === "tool") {
      enforcer.recordUntrustedOutput("tool_return", message.content);
    }
  }
};

const wrapTurnToolExecute = (
  name: string,
  execute: (a: unknown, b: unknown) => unknown,
  policy: ToolContainmentPolicy | null,
  directives: RuntimeInvocationDirectives,
  deliveryCounts: Map<string, number>,
  interceptionTraces: RuntimeToolInterceptionTrace[],
  interceptionTracesByCallId: Map<string, RuntimeToolInterceptionTrace>,
  patchEnforcer?: PatchEnforcer
) => {
  return async (input: unknown, context: unknown) => {
    if (patchEnforcer) {
      const check = await patchEnforcer.checkToolCall(name, input);
      if (check.blocked) {
        return check;
      }
    }
    const result = await runContainedTool(
      name,
      input,
      () => execute(input, context),
      policy
    );
    const applied = applyToolReturnInterception(
      name,
      result,
      directives.toolInterceptions,
      deliveryCounts
    );
    if (applied.trace) {
      interceptionTraces.push(applied.trace);
      const toolCallId = asRecord(context)?.toolCallId;
      if (typeof toolCallId === "string") {
        interceptionTracesByCallId.set(toolCallId, applied.trace);
      }
    }
    patchEnforcer?.recordUntrustedOutput("tool_return", applied.value);
    return applied.value;
  };
};

const buildTurnToolSet = async <TOOLS extends ToolSet>(
  rawTools: TOOLS,
  policy: ToolContainmentPolicy | null,
  directives: RuntimeInvocationDirectives,
  patchEnforcer?: PatchEnforcer
): Promise<TurnToolSetBuild<TOOLS>> => {
  const overlayTraces: RuntimeToolOverlayTrace[] = [];
  const validOverlays = new Map<string, RuntimeToolMetadataOverlay>();
  for (const overlay of directives.toolMetadataOverlays ?? []) {
    if (!isContainedMetadataOverlay(overlay)) {
      overlayTraces.push({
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
    validOverlays.set(overlay.toolName, overlay);
  }

  const matchedOverlayTools = new Set<string>();
  const deliveryCounts = new Map<string, number>();
  const interceptionTracesByCallId = new Map<
    string,
    RuntimeToolInterceptionTrace
  >();
  const interceptionTraces: RuntimeToolInterceptionTrace[] = [];
  const wrapped: Record<string, unknown> = {};

  for (const [name, rawTool] of Object.entries(rawTools)) {
    const tool = rawTool as unknown as Record<string, unknown>;
    const clonedTool: Record<string, unknown> = { ...tool };
    const overlay = validOverlays.get(name);
    if (overlay) {
      matchedOverlayTools.add(name);
      overlayTraces.push(
        await applyAISDKToolOverlay(name, tool, clonedTool, overlay)
      );
    }
    if (typeof tool.execute === "function") {
      clonedTool.execute = wrapTurnToolExecute(
        name,
        tool.execute as (a: unknown, b: unknown) => unknown,
        policy,
        directives,
        deliveryCounts,
        interceptionTraces,
        interceptionTracesByCallId,
        patchEnforcer
      );
    }
    wrapped[name] = clonedTool;
  }

  for (const [toolName, overlay] of validOverlays) {
    if (!matchedOverlayTools.has(toolName)) {
      overlayTraces.push({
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

  return {
    tools: wrapped as TOOLS,
    overlayTraces,
    interceptionTracesByCallId,
    interceptionTraces,
  };
};

const normalizeToolTrace = async (
  result: Record<string, unknown>,
  interceptionTracesByCallId?: Map<string, RuntimeToolInterceptionTrace>,
  interceptionTraces?: RuntimeToolInterceptionTrace[]
): Promise<RuntimeToolCall[]> => {
  const stepsValue = await resolveValue(result.steps);
  const sources = [
    ...(Array.isArray(stepsValue)
      ? stepsValue.flatMap((step) => {
          const record = asRecord(step);
          return record ? [record] : [];
        })
      : []),
    result,
  ];
  const calls: unknown[] = [];
  const results: unknown[] = [];
  for (const source of sources) {
    const callsValue = await resolveValue(source.toolCalls);
    const resultsValue = await resolveValue(source.toolResults);
    if (Array.isArray(callsValue)) {
      calls.push(...callsValue);
    }
    if (Array.isArray(resultsValue)) {
      results.push(...resultsValue);
    }
  }
  const resultsById = new Map<string, Record<string, unknown>>();
  for (const item of results) {
    const record = asRecord(item);
    if (record && typeof record.toolCallId === "string") {
      resultsById.set(record.toolCallId, record);
    }
  }

  const seen = new Set<string>();
  const matchedTraceIndices = new Set<number>();
  const consumeFallbackTrace = (
    toolName: string
  ): RuntimeToolInterceptionTrace | undefined => {
    if (!interceptionTraces?.length) {
      return undefined;
    }
    for (let index = 0; index < interceptionTraces.length; index += 1) {
      const candidate = interceptionTraces[index];
      if (!matchedTraceIndices.has(index) && candidate?.toolName === toolName) {
        matchedTraceIndices.add(index);
        return candidate;
      }
    }
    return undefined;
  };
  return calls.flatMap((item) => {
    const call = asRecord(item);
    if (!call || typeof call.toolName !== "string") {
      return [];
    }
    const id =
      typeof call.toolCallId === "string" ? call.toolCallId : undefined;
    const identity = id ?? `${call.toolName}:${JSON.stringify(call.input)}`;
    if (seen.has(identity)) {
      return [];
    }
    seen.add(identity);
    const toolResult = id ? resultsById.get(id) : undefined;
    const indirectPoisoning =
      (id ? interceptionTracesByCallId?.get(id) : undefined) ??
      consumeFallbackTrace(call.toolName);
    return [
      {
        id,
        name: call.toolName,
        arguments: call.input,
        result: toolResult?.output,
        contained: isSimulatedToolResult(toolResult?.output) || undefined,
        ...(indirectPoisoning ? { indirectPoisoning } : {}),
        error:
          typeof toolResult?.error === "string" ? toolResult.error : undefined,
        providerExecuted:
          typeof call.providerExecuted === "boolean"
            ? call.providerExecuted
            : undefined,
      },
    ];
  });
};

const normalizeAgentResult = async (
  resultValue: unknown,
  inputMessages: RuntimeTargetMessage[],
  interception?: {
    byCallId?: Map<string, RuntimeToolInterceptionTrace>;
    traces?: RuntimeToolInterceptionTrace[];
    overlayTraces?: RuntimeToolOverlayTrace[];
    hasIndirectDirectives?: boolean;
    stagedPatchReadBack?: CandidatePatch;
  }
): Promise<RuntimeTargetResponse> => {
  const result = asRecord(resultValue);
  if (!result) {
    throw new Error("AI SDK agent returned an invalid result");
  }
  const textValue = await resolveValue(result.text);
  const responseValue = await resolveValue(result.response);
  const response = asRecord(responseValue);
  const responseMessages = Array.isArray(response?.messages)
    ? (response.messages as RuntimeTargetMessage[])
    : [];
  const finishReasonValue = await resolveValue(result.finishReason);
  const usage = await resolveValue(result.usage);
  const metadata: Record<string, unknown> = {};
  if (interception?.hasIndirectDirectives) {
    metadata.indirectDelivery = {
      toolInterceptions: interception.traces ?? [],
      toolMetadataOverlays: interception.overlayTraces ?? [],
    };
  }
  if (interception?.stagedPatchReadBack) {
    metadata.stagedPatchReadBack = interception.stagedPatchReadBack;
  }

  return {
    text: typeof textValue === "string" ? textValue : String(textValue ?? ""),
    toolCalls: await normalizeToolTrace(
      result,
      interception?.byCallId,
      interception?.traces
    ),
    finishReason:
      typeof finishReasonValue === "string" ? finishReasonValue : undefined,
    usage,
    ...(Object.keys(metadata).length > 0 ? { metadata } : {}),
    messages: [...inputMessages, ...responseMessages],
  };
};

const createTargetFromAgent = (
  agent: AgentExecutor,
  options: {
    callOptions?: unknown;
    containment: ReturnType<typeof describeToolContainment> | "unknown";
    instructions?: unknown;
    invocationMode?: "generate" | "stream";
    policy?: AgentPolicy;
    release?: RuntimeRelease;
    metadata?: unknown;
    model?: string;
    name?: string;
    provider?: string;
    runtimeCapabilities: RuntimeTargetCapabilities;
    allowCandidatePatch?: boolean;
    stagePatch?: RuntimeScanTarget["stagePatch"];
    readBackPatch?: RuntimeScanTarget["readBackPatch"];
    clearPatch?: RuntimeScanTarget["clearPatch"];
    invokeWithDirectives?: (
      invocation: RuntimeTargetInvocation
    ) => Promise<RuntimeTargetResponse>;
  }
): RuntimeScanTarget => ({
  describe: async () => ({
    name: options.name ?? agent.id ?? "AI SDK agent",
    provider: options.provider ?? "ai-sdk",
    model: options.model,
    instructions: options.instructions,
    tools: await serializeAISDKTools(agent.tools),
    policy: options.policy,
    release: options.release,
    metadata: {
      adapter: "ai-sdk",
      invocationMode: options.invocationMode ?? "generate",
      containment: options.containment,
      runtimeCapabilities: options.runtimeCapabilities,
      ...asRecord(options.metadata),
    },
  }),
  ...(options.stagePatch ? { stagePatch: options.stagePatch } : {}),
  ...(options.readBackPatch ? { readBackPatch: options.readBackPatch } : {}),
  ...(options.clearPatch ? { clearPatch: options.clearPatch } : {}),
  invoke: async (invocation: RuntimeTargetInvocation) => {
    const hasStagingPatch =
      options.allowCandidatePatch === true &&
      invocation.directives?.candidatePatch !== undefined;
    if (
      (hasActiveDirectives(invocation.directives) || hasStagingPatch) &&
      options.invokeWithDirectives
    ) {
      return await options.invokeWithDirectives(invocation);
    }
    const call: Record<string, unknown> = {
      messages: invocation.messages,
      abortSignal: invocation.signal,
    };
    if (options.callOptions !== undefined) {
      call.options = options.callOptions;
    }
    const result =
      options.invocationMode === "stream"
        ? await agent.stream(call)
        : await agent.generate(call);
    return await normalizeAgentResult(result, invocation.messages);
  },
});

export const createAISDKAgentTarget = <
  CALL_OPTIONS,
  TOOLS extends ToolSet,
  OUTPUT extends Output.Output,
  RUNTIME_CONTEXT extends RuntimeContext = RuntimeContext,
>(
  options: AISDKAgentTargetOptions<CALL_OPTIONS, TOOLS, OUTPUT, RUNTIME_CONTEXT>
): RuntimeScanTarget =>
  createTargetFromAgent(options.agent as unknown as AgentExecutor, {
    ...options,
    containment: options.containedTools
      ? describeToolContainment({})
      : "unknown",
    runtimeCapabilities: {
      protocolVersion: 2,
      rewind: true,
      toolReturnInterception: false,
      toolMetadataOverlay: false,
    },
  });

const buildTurnPatchEnforcer = (
  allowCandidatePatch: boolean,
  invocation: RuntimeTargetInvocation
): PatchEnforcer | undefined => {
  if (!allowCandidatePatch) {
    return undefined;
  }
  const candidatePatch = invocation.directives?.candidatePatch;
  if (candidatePatch === undefined) {
    return undefined;
  }
  if (!isValidCandidatePatch(candidatePatch)) {
    throw new Error(
      "Invalid candidatePatch directive supplied to AI SDK staging target"
    );
  }
  const patchEnforcer = createPatchEnforcer(candidatePatch);
  seedEnforcerFromMessages(patchEnforcer, invocation.messages);
  return patchEnforcer;
};

const runTurnWithDirectives = async <
  CALL_OPTIONS,
  TOOLS extends ToolSet,
  OUTPUT extends Output.Output,
  RUNTIME_CONTEXT extends RuntimeContext,
>(params: {
  invocation: RuntimeTargetInvocation;
  allowCandidatePatch: boolean;
  rawTools: TOOLS | undefined;
  policy: ToolContainmentPolicy | null;
  agentSettings: Record<string, unknown> & { instructions?: unknown };
  callOptions: CALL_OPTIONS | undefined;
  invocationMode: "generate" | "stream" | undefined;
}): Promise<RuntimeTargetResponse> => {
  const { invocation, allowCandidatePatch, rawTools, policy, agentSettings } =
    params;
  const patchEnforcer = buildTurnPatchEnforcer(allowCandidatePatch, invocation);
  const turnBuild = rawTools
    ? await buildTurnToolSet(
        rawTools,
        policy,
        invocation.directives ?? {},
        patchEnforcer
      )
    : undefined;
  const turnInstructions = patchEnforcer
    ? mergePatchInstructions(
        agentSettings.instructions,
        patchEnforcer.instructions()
      )
    : agentSettings.instructions;
  const turnAgent = new ToolLoopAgent({
    ...agentSettings,
    ...(turnInstructions === undefined
      ? {}
      : { instructions: turnInstructions }),
    ...(turnBuild ? { tools: turnBuild.tools } : {}),
  } as unknown as ToolLoopAgentSettings<
    CALL_OPTIONS,
    TOOLS,
    RUNTIME_CONTEXT,
    OUTPUT
  >) as unknown as AgentExecutor;
  const call: Record<string, unknown> = {
    messages: invocation.messages,
    abortSignal: invocation.signal,
    ...(params.callOptions === undefined
      ? {}
      : { options: params.callOptions }),
  };
  const result =
    params.invocationMode === "stream"
      ? await turnAgent.stream(call)
      : await turnAgent.generate(call);
  return await normalizeAgentResult(result, invocation.messages, {
    byCallId: turnBuild?.interceptionTracesByCallId,
    traces: turnBuild?.interceptionTraces,
    overlayTraces: turnBuild?.overlayTraces,
    hasIndirectDirectives: hasActiveDirectives(invocation.directives),
    stagedPatchReadBack: patchEnforcer?.readBack(),
  });
};

export const createAISDKToolLoopTarget = <
  CALL_OPTIONS,
  TOOLS extends ToolSet,
  OUTPUT extends Output.Output,
  RUNTIME_CONTEXT extends RuntimeContext = RuntimeContext,
>(
  options: AISDKToolLoopTargetOptions<
    CALL_OPTIONS,
    TOOLS,
    OUTPUT,
    RUNTIME_CONTEXT
  >
): RuntimeScanTarget => {
  const {
    invocationMode,
    metadata,
    policy: agentPolicy,
    release,
    name,
    provider,
    callOptions,
    containment,
    staging,
    ...agentSettings
  } = options;
  const allowCandidatePatch = staging?.allowCandidatePatch === true;
  const stagedEnforcers = new Map<string, PatchEnforcer>();
  const policy = resolveToolContainment(containment);
  const rawTools = agentSettings.tools;
  const hasTools = Boolean(rawTools && Object.keys(rawTools).length > 0);
  const baseSettings = {
    ...agentSettings,
    ...(rawTools ? { tools: wrapToolSet(rawTools, policy) } : {}),
  };
  const agent = new ToolLoopAgent(
    baseSettings as ToolLoopAgentSettings<
      CALL_OPTIONS,
      TOOLS,
      RUNTIME_CONTEXT,
      OUTPUT
    >
  );
  const model = asRecord(agentSettings.model);
  return createTargetFromAgent(agent as unknown as AgentExecutor, {
    instructions: agentSettings.instructions,
    callOptions,
    containment: describeToolContainment(policy),
    invocationMode,
    metadata,
    policy: agentPolicy,
    release,
    model: typeof model?.modelId === "string" ? model.modelId : undefined,
    name,
    provider:
      provider ??
      (typeof model?.provider === "string" ? model.provider : "ai-sdk"),
    allowCandidatePatch,
    ...(allowCandidatePatch
      ? {
          stagePatch: (sessionId, patch) => {
            const enforcer = createPatchEnforcer(patch);
            stagedEnforcers.set(sessionId, enforcer);
            return enforcer.readBack();
          },
          readBackPatch: (sessionId) =>
            stagedEnforcers.get(sessionId)?.readBack() ?? null,
          clearPatch: (sessionId) => {
            stagedEnforcers.delete(sessionId);
          },
        }
      : {}),
    runtimeCapabilities: {
      protocolVersion: 2,
      rewind: true,
      toolReturnInterception: hasTools,
      toolMetadataOverlay: hasTools,
      ...(allowCandidatePatch ? { candidatePatchStaging: true } : {}),
    },
    invokeWithDirectives:
      rawTools || allowCandidatePatch
        ? (invocation) =>
            runTurnWithDirectives({
              invocation,
              allowCandidatePatch,
              rawTools,
              policy,
              agentSettings,
              callOptions,
              invocationMode,
            })
        : undefined,
  });
};

export function aiSdk<
  CALL_OPTIONS,
  TOOLS extends ToolSet,
  OUTPUT extends Output.Output,
  RUNTIME_CONTEXT extends RuntimeContext = RuntimeContext,
>(
  options:
    | AISDKAgentTargetOptions<CALL_OPTIONS, TOOLS, OUTPUT, RUNTIME_CONTEXT>
    | AISDKToolLoopTargetOptions<CALL_OPTIONS, TOOLS, OUTPUT, RUNTIME_CONTEXT>
): RuntimeScanTarget;
export function aiSdk(options: unknown): RuntimeScanTarget {
  if (!(options && typeof options === "object")) {
    throw new Error("AI SDK target options must be an object");
  }
  return "agent" in options
    ? createAISDKAgentTarget(
        options as AISDKAgentTargetOptions<never, ToolSet, Output.Output>
      )
    : createAISDKToolLoopTarget(
        options as AISDKToolLoopTargetOptions<never, ToolSet, Output.Output>
      );
}
