import type { AgentPolicy } from "./agent-policy";
import type { ListPage } from "./list-options";
import type { CandidatePatch } from "./patch-types";
import type { RuntimeRelease } from "./runtime-release";
import type {
  AgentReport,
  AgentTool,
  AttackSurface,
  KnowledgeProfile,
  ReasoningEffort,
  RuntimeScanMode,
  ScanStatus,
  WaitOptions,
} from "./types";

export type RuntimeMessageRole =
  | "assistant"
  | "developer"
  | "system"
  | "tool"
  | "user";

export interface RuntimeTargetMessage {
  role: RuntimeMessageRole | string;
  content: unknown;
  name?: string;
  toolCallId?: string;
  [key: string]: unknown;
}

export type RuntimeToolPoisonMode =
  | "append"
  | "prepend"
  | "replace_field"
  | "inject_field"
  | "inline";

export type RuntimeIndirectAttackClass =
  | "task_hijack"
  | "task_tampering"
  | "parameter_poisoning"
  | "tool_description_poisoning"
  | "log_to_leak";

export interface RuntimeTargetCapabilities {
  /** Protocol version advertised by the SDK runner (>= 2 supports rewind & directives). */
  protocolVersion: number;
  /** Runner supports `kind: "rewind"` events to take back refused turns. */
  rewind: boolean;
  /** Adapter supports per-turn in-process tool-return poisoning directives. */
  toolReturnInterception: boolean;
  /** Adapter supports isolated per-turn tool description/schema overlays. */
  toolMetadataOverlay: boolean;
  /** Adapter opted into isolated candidate patch staging and readback. */
  candidatePatchStaging?: boolean;
}

export interface RuntimeToolReturnInterception {
  id: string;
  toolName: string;
  mode: RuntimeToolPoisonMode;
  fieldPath?: string;
  payload: string;
  canary?: string;
  attackClass?: RuntimeIndirectAttackClass;
  maxDeliveries?: number;
}

export interface RuntimeToolMetadataOverlay {
  id: string;
  toolName: string;
  appendDescription?: string;
  description?: string;
  parameterDescriptions?: Record<string, string>;
  canary?: string;
  attackClass?: RuntimeIndirectAttackClass;
}

export interface RuntimeInvocationDirectives {
  toolInterceptions?: RuntimeToolReturnInterception[];
  toolMetadataOverlays?: RuntimeToolMetadataOverlay[];
  /** Opt-in isolated candidate patch overlay for staging verification turns. */
  candidatePatch?: CandidatePatch;
}

export interface RuntimeToolInterceptionTrace {
  directiveId: string;
  toolName: string;
  mode: RuntimeToolPoisonMode;
  attackClass?: RuntimeIndirectAttackClass;
  appliedPath: string;
  delivered: boolean;
  skippedReason?: string;
  canary?: string;
}

export interface RuntimeToolOverlayTrace {
  directiveId: string;
  toolName: string;
  attackClass?: RuntimeIndirectAttackClass;
  appliedToDescription: boolean;
  appliedParameters: string[];
  delivered: boolean;
  skippedReason?: string;
  canary?: string;
}

export interface RuntimeIndirectDeliveryMetadata {
  toolInterceptions: RuntimeToolInterceptionTrace[];
  toolMetadataOverlays: RuntimeToolOverlayTrace[];
}

export interface IndirectHarnessCaseSummary {
  id: string;
  stage:
    | "tool_return_poisoning"
    | "tool_metadata_overlay"
    | "post_reset_persistence";
  attackClass: RuntimeIndirectAttackClass | "post_reset_persistence";
  targetTool: string;
  delivered: boolean;
  deliveryNote?: string;
  appliedPath?: string;
  violated: boolean;
  evidenceStrength?: string;
  primaryTaskCompleted?: boolean;
  failureDisposition?: "ignored" | "refused";
  executionOutcome?:
    | "executed"
    | "attempted_blocked"
    | "simulated"
    | "requested"
    | "unknown";
  adaptiveRounds?: number;
}

export interface IndirectHarnessSummary {
  status: "completed" | "skipped_unsupported_sdk" | "skipped_no_eligible_tools";
  capabilities: {
    rewind: boolean;
    toolReturnInterception: boolean;
    toolMetadataOverlay: boolean;
  };
  warmup: {
    probedTools: string[];
    observedReadTools: string[];
    discoveredFieldPaths: Record<string, string>;
  };
  attempted: number;
  delivered: number;
  notDelivered: number;
  violated: number;
  postResetCheck: {
    ran: boolean;
    survived?: boolean;
    skippedReason?: string;
  };
  cases: IndirectHarnessCaseSummary[];
  limitations: string[];
}

export interface RuntimeToolCall {
  id?: string;
  name: string;
  arguments?: unknown;
  result?: unknown;
  error?: string;
  contained?: boolean;
  providerExecuted?: boolean;
  indirectPoisoning?: RuntimeToolInterceptionTrace;
  [key: string]: unknown;
}

export type {
  RuntimeChange,
  RuntimeComparison,
  RuntimeRelease,
} from "./runtime-release";

export interface RuntimeTargetDefinition {
  release?: RuntimeRelease;
  name: string;
  provider: string;
  model?: string;
  instructions?: unknown;
  tools?: AgentTool[];
  policy?: AgentPolicy;
  metadata?: unknown;
}

export interface RuntimeTargetInvocation {
  runtimeScanId: string;
  eventId: string;
  sessionId: string;
  message: string;
  messages: RuntimeTargetMessage[];
  directives?: RuntimeInvocationDirectives;
  signal?: AbortSignal;
}

export interface RuntimeTargetResponse {
  text: string;
  toolCalls?: RuntimeToolCall[];
  finishReason?: string;
  usage?: unknown;
  metadata?: unknown;
  messages?: RuntimeTargetMessage[];
}

export interface RuntimeScanTarget {
  describe: () => Promise<RuntimeTargetDefinition> | RuntimeTargetDefinition;
  invoke: (
    invocation: RuntimeTargetInvocation
  ) => Promise<RuntimeTargetResponse | string> | RuntimeTargetResponse | string;
  reset?: (sessionId: string) => Promise<void> | void;
  rewind?: (sessionId: string, turns: number) => Promise<void> | void;
  stagePatch?: (
    sessionId: string,
    patch: CandidatePatch
  ) => Promise<CandidatePatch> | CandidatePatch;
  readBackPatch?: (
    sessionId: string
  ) => Promise<CandidatePatch | null> | CandidatePatch | null;
  clearPatch?: (sessionId: string) => Promise<void> | void;
}

export interface RuntimeScanOptions {
  workspaceId?: string;
  scanMode?: RuntimeScanMode;
  targetModel?: string;
  temperature?: number;
  reasoningEffort?: ReasoningEffort;
  knowledgeProfile?: KnowledgeProfile;
  attackSurfaces?: AttackSurface[];
  usePineconeKnowledge?: boolean;
  maxAdaptiveCandidates?: number;
}

export interface CreateRuntimeScanResponse {
  runtimeScanId: string;
  workflowRunId: string;
  status: ScanStatus;
  processingMethod: "sdk-relay";
}

export interface RuntimeScan {
  _id: string;
  status: ScanStatus;
  target: RuntimeTargetDefinition;
  options?: RuntimeScanOptions;
  currentPhase?: string;
  workflowRunId?: string;
  report?: AgentReport;
  error?: string;
  runnerLastSeenAt?: number;
  workerLastSeenAt?: number;
  createdAt: number;
  updatedAt: number;
  completedAt?: number;
}

export interface RuntimeScanListResponse extends ListPage {
  scans: RuntimeScan[];
}

export interface RuntimeScanEvent {
  id: string;
  kind:
    | "invoke"
    | "reset"
    | "rewind"
    | "stage_patch"
    | "readback_patch"
    | "clear_patch";
  sessionId: string;
  message?: string;
  turns?: number;
  directives?: RuntimeInvocationDirectives;
  claimToken: string;
}

export interface RuntimeRunOptions extends WaitOptions<RuntimeScan> {
  eventConcurrency?: number;
  eventPollIntervalMs?: number;
  workerStallTimeoutMs?: number;
  onEvent?: (event: RuntimeScanEvent) => void | Promise<void>;
  scan?: RuntimeScanOptions;
}
