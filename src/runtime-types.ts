import type { ListPage } from "./list-options";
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

export interface RuntimeToolCall {
  id?: string;
  name: string;
  arguments?: unknown;
  result?: unknown;
  error?: string;
  providerExecuted?: boolean;
  [key: string]: unknown;
}

export interface RuntimeTargetDefinition {
  name: string;
  provider: string;
  model?: string;
  instructions?: unknown;
  tools?: AgentTool[];
  metadata?: unknown;
}

export interface RuntimeTargetInvocation {
  runtimeScanId: string;
  eventId: string;
  sessionId: string;
  message: string;
  messages: RuntimeTargetMessage[];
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
  kind: "invoke" | "reset";
  sessionId: string;
  message?: string;
  claimToken: string;
}

export interface RuntimeRunOptions extends WaitOptions<RuntimeScan> {
  eventConcurrency?: number;
  eventPollIntervalMs?: number;
  workerStallTimeoutMs?: number;
  onEvent?: (event: RuntimeScanEvent) => void | Promise<void>;
  scan?: RuntimeScanOptions;
}
