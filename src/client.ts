import { path } from "./api-path";
import { AuditLogApi } from "./audit-log";
import {
  ZeroLeaksAbortError,
  ZeroLeaksError,
  ZeroLeaksScanError,
  ZeroLeaksTimeoutError,
} from "./errors";
import {
  encodeRuntimeEventCompletion,
  type RuntimeEventCompletion,
} from "./event-payload";
import { FixVerificationsApi } from "./fix-verifications";
import {
  type AgentConfigListOptions,
  type AgentScanListOptions,
  listQuery,
  type RuntimeScanListOptions,
} from "./list-options";
import { sleep, waitForScan, withPollRetries } from "./polling";
import {
  createStagedPatchSession,
  runStagingVerification,
  type StagedPatchSession,
  type StagingRun,
} from "./runtime-staging";
import { SkillScansApi } from "./skill-scans";
import { Transport } from "./transport";
import { TriageApi } from "./triage";
import type {
  AgentConfig,
  AgentConfigInput,
  AgentConfigListResponse,
  AgentConfigUpdateInput,
  AgentReport,
  AgentScanListResponse,
  AgentScanOptions,
  AgentScanResult,
  CapabilitiesResponse,
  CompletedAgentScanResult,
  CreateRuntimeScanResponse,
  CreateScanRequest,
  CreateScanResponse,
  HealthResponse,
  ListOptions,
  ReportListResponse,
  RuntimeRunOptions,
  RuntimeScan,
  RuntimeScanEvent,
  RuntimeScanListResponse,
  RuntimeScanOptions,
  RuntimeScanTarget,
  RuntimeTargetCapabilities,
  RuntimeTargetDefinition,
  RuntimeTargetMessage,
  RuntimeTargetResponse,
  ScanListResponse,
  ScanReport,
  ScanResult,
  ShieldPolicyRecommendation,
  WaitOptions,
} from "./types";

const DEFAULT_WAIT_TIMEOUT_MS = 30 * 60 * 1000;
const DEFAULT_RUNTIME_EVENT_POLL_INTERVAL_MS = 500;
const DEFAULT_RUNTIME_EVENT_CONCURRENCY = 8;
const DEFAULT_RUNTIME_WORKER_STALL_TIMEOUT_MS = 6 * 60 * 1000;
const MAX_SESSION_SNAPSHOTS = 40;
const MAX_REWIND_TURNS = 20;
const TERMINAL_STATUSES = new Set([
  "completed",
  "failed",
  "cancelled",
  "canceled",
]);

const withRunnerCapabilities = (
  definition: RuntimeTargetDefinition
): RuntimeTargetDefinition => {
  const existingMetadata =
    definition.metadata &&
    typeof definition.metadata === "object" &&
    !Array.isArray(definition.metadata)
      ? (definition.metadata as Record<string, unknown>)
      : {};
  const existingCaps =
    existingMetadata.runtimeCapabilities &&
    typeof existingMetadata.runtimeCapabilities === "object" &&
    !Array.isArray(existingMetadata.runtimeCapabilities)
      ? (existingMetadata.runtimeCapabilities as Record<string, unknown>)
      : {};
  const runtimeCapabilities: RuntimeTargetCapabilities = {
    protocolVersion: 2,
    rewind: existingCaps.rewind !== false,
    toolReturnInterception: existingCaps.toolReturnInterception === true,
    toolMetadataOverlay: existingCaps.toolMetadataOverlay === true,
    ...(existingCaps.candidatePatchStaging === true
      ? { candidatePatchStaging: true }
      : {}),
  };
  return {
    ...definition,
    metadata: {
      ...existingMetadata,
      runtimeCapabilities,
    },
  };
};

export interface ZeroLeaksOptions {
  apiKey?: string;
  baseUrl?: string;
  timeoutMs?: number;
  fetch?: typeof globalThis.fetch;
}

/** Target failures the hosted scan has been told about. */
const reportedTargetFailures = new WeakSet<ZeroLeaksScanError>();

const sanitizeForTransport = (
  value: unknown,
  seen: WeakSet<object> = new WeakSet()
): unknown => {
  if (
    value === null ||
    typeof value === "boolean" ||
    typeof value === "number" ||
    typeof value === "string"
  ) {
    return value;
  }
  if (typeof value === "bigint") {
    return value.toString();
  }
  if (
    value === undefined ||
    typeof value === "function" ||
    typeof value === "symbol"
  ) {
    return undefined;
  }
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (value instanceof Error) {
    return {
      message: value.message,
      name: value.name,
      stack: value.stack,
    };
  }
  if (value instanceof Uint8Array) {
    return Array.from(value);
  }
  if (typeof value !== "object") {
    return String(value);
  }
  if (seen.has(value)) {
    return "[Circular]";
  }
  seen.add(value);
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeForTransport(item, seen));
  }

  const sanitized: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value)) {
    const normalized = sanitizeForTransport(item, seen);
    if (normalized !== undefined) {
      sanitized[key] = normalized;
    }
  }
  return sanitized;
};

const normalizeRuntimeTargetResponse = (
  value: RuntimeTargetResponse | string
): RuntimeTargetResponse => {
  if (typeof value === "string") {
    return { text: value };
  }
  if (!value || typeof value.text !== "string") {
    throw new ZeroLeaksError("Runtime target must return text", {
      code: "INVALID_TARGET_RESPONSE",
    });
  }
  return value;
};

class ScansApi {
  private readonly reports: ReportsApi;
  private readonly transport: Transport;

  constructor(transport: Transport, reports: ReportsApi) {
    this.transport = transport;
    this.reports = reports;
  }

  /**
   * @deprecated Prompt scans are retired. The server answers 410 Gone and this
   * call rejects with a `ZeroLeaksError` whose `code` is
   * `"PROMPT_SCANS_RETIRED"`. Use `agentScans.run` or `runtimeScans.run` to
   * test a deployed agent, or the source-available CLI (`npm i -g zeroleaks`) for a
   * standalone prompt. `get`, `list`, `cancel`, and `wait` keep working for
   * historical scans.
   */
  create(input: CreateScanRequest): Promise<CreateScanResponse> {
    return this.transport.request("/api/v1/scans", {
      method: "POST",
      body: input,
    });
  }

  get(scanId: string, signal?: AbortSignal): Promise<ScanResult> {
    return this.transport.request(path`/api/v1/scans/${scanId}`, { signal });
  }

  list(options: ListOptions = {}): Promise<ScanListResponse> {
    return this.transport.request("/api/v1/scans", {
      query: {
        cursor: options.cursor,
        limit: options.limit,
        workspaceId: options.workspaceId,
      },
    });
  }

  cancel(scanId: string): Promise<{ success: boolean }> {
    return this.transport.request(path`/api/v1/scans/${scanId}/cancel`, {
      method: "POST",
    });
  }

  async wait(
    scanId: string,
    options: WaitOptions<ScanResult> = {}
  ): Promise<ScanResult> {
    return await waitForScan(
      () => this.get(scanId, options.signal),
      (result) => result.scan.status,
      `Timed out waiting for scan ${scanId}`,
      options
    );
  }

  /**
   * @deprecated Prompt scans are retired. Rejects with the same
   * `PROMPT_SCANS_RETIRED` `ZeroLeaksError` as `create` before any polling
   * starts. Use `agentScans.run` or `runtimeScans.run` instead.
   */
  async run(
    input: CreateScanRequest,
    options: WaitOptions<ScanResult> = {}
  ): Promise<{ scan: ScanResult["scan"]; report: ScanReport }> {
    const created = await this.create(input);
    const result = await this.wait(created.scanId, options);
    if (result.scan.status !== "completed") {
      throw new ZeroLeaksScanError(
        created.scanId,
        `Scan ended with status ${result.scan.status}`,
        result
      );
    }

    const report =
      result.report ?? (await this.reports.getByScan(created.scanId));
    return { scan: result.scan, report };
  }
}

class ReportsApi {
  private readonly transport: Transport;

  constructor(transport: Transport) {
    this.transport = transport;
  }

  get(reportId: string): Promise<ScanReport> {
    return this.transport.request(path`/api/v1/reports/${reportId}`);
  }

  getByScan(scanId: string): Promise<ScanReport> {
    return this.transport.request(path`/api/v1/reports/by-scan/${scanId}`);
  }

  list(options: ListOptions = {}): Promise<ReportListResponse> {
    return this.transport.request("/api/v1/reports", {
      query: {
        cursor: options.cursor,
        limit: options.limit,
        workspaceId: options.workspaceId,
      },
    });
  }
}

class AgentConfigsApi {
  private readonly transport: Transport;

  constructor(transport: Transport) {
    this.transport = transport;
  }

  /** Takes an options object; a bare workspace ID still works. */
  list(
    options?: AgentConfigListOptions | string
  ): Promise<AgentConfigListResponse> {
    return this.transport.request("/api/v1/agent-configs", {
      query: listQuery(options, "workspaceId", ["workspaceId"]),
    });
  }

  /** One configuration. Stored credentials and header values are not returned. */
  get(configId: string, signal?: AbortSignal): Promise<AgentConfig> {
    return this.transport.request(path`/api/v1/agent-configs/${configId}`, {
      signal,
    });
  }

  create(input: AgentConfigInput): Promise<{ id: string }> {
    return this.transport.request("/api/v1/agent-configs", {
      method: "POST",
      body: input,
    });
  }

  /** Partial update: omitted fields keep their stored values. */
  update(
    configId: string,
    input: AgentConfigUpdateInput
  ): Promise<{ success: boolean }> {
    return this.transport.request(path`/api/v1/agent-configs/${configId}`, {
      method: "PATCH",
      body: input,
    });
  }

  delete(configId: string): Promise<{ success: boolean }> {
    return this.transport.request(path`/api/v1/agent-configs/${configId}`, {
      method: "DELETE",
    });
  }
}

class AgentScansApi {
  private readonly transport: Transport;

  constructor(transport: Transport) {
    this.transport = transport;
  }

  create(
    agentConfigId: string,
    options: AgentScanOptions = {}
  ): Promise<{
    scanId: string;
    workflowRunId: string;
    processingMethod: "workflow";
  }> {
    return this.transport.request("/api/v1/agent-scans", {
      method: "POST",
      body: { agentConfigId, depth: options.depth },
    });
  }

  get(scanId: string, signal?: AbortSignal): Promise<AgentScanResult> {
    return this.transport.request(path`/api/v1/agent-scans/${scanId}`, {
      signal,
    });
  }

  /** Takes an options object; a bare workspace ID still works. */
  list(
    options?: AgentScanListOptions | string
  ): Promise<AgentScanListResponse> {
    return this.transport.request("/api/v1/agent-scans", {
      query: listQuery(options, "workspaceId", [
        "cursor",
        "limit",
        "workspaceId",
      ]),
    });
  }

  cancel(scanId: string): Promise<{ success: boolean }> {
    return this.transport.request(path`/api/v1/agent-scans/${scanId}/cancel`, {
      method: "POST",
    });
  }

  /**
   * The Shield tool policy written from a completed scan's report: an allow
   * list of the declared tools, labels from the scan's boundaries, and which
   * findings a runtime policy does and does not close. Rejects with status
   * 409 and code `REPORT_NOT_READY` until the scan has a report.
   */
  policy(
    scanId: string,
    signal?: AbortSignal
  ): Promise<ShieldPolicyRecommendation> {
    return this.transport.request(path`/api/v1/agent-scans/${scanId}/policy`, {
      signal,
    });
  }

  async wait(
    scanId: string,
    options: WaitOptions<AgentScanResult> = {}
  ): Promise<AgentScanResult> {
    return await waitForScan(
      () => this.get(scanId, options.signal),
      (result) => result.scan.status,
      `Timed out waiting for agent scan ${scanId}`,
      options
    );
  }

  /**
   * Starts a scan and waits for it. Resolves only with a completed scan and
   * its report; any other outcome rejects with `ZeroLeaksScanError`.
   */
  async run(
    agentConfigId: string,
    options: WaitOptions<AgentScanResult> & AgentScanOptions = {}
  ): Promise<CompletedAgentScanResult> {
    const { depth, ...waitOptions } = options;
    const created = await this.create(agentConfigId, { depth });
    const result = await this.wait(created.scanId, waitOptions);
    if (result.scan.status !== "completed") {
      throw new ZeroLeaksScanError(
        created.scanId,
        `Agent scan ended with status ${result.scan.status}`,
        result
      );
    }
    if (!result.report) {
      throw new ZeroLeaksScanError(
        created.scanId,
        "Agent scan completed without a report",
        result
      );
    }
    return { ...result, report: result.report };
  }
}

class RuntimeScansApi {
  private readonly transport: Transport;

  constructor(transport: Transport) {
    this.transport = transport;
  }

  create(
    target: RuntimeTargetDefinition,
    options: RuntimeScanOptions = {}
  ): Promise<CreateRuntimeScanResponse> {
    const { workspaceId, ...scanOptions } = options;
    return this.transport.request("/api/v1/runtime-scans", {
      method: "POST",
      body: {
        target: sanitizeForTransport(target),
        options: sanitizeForTransport(scanOptions),
        workspaceId,
      },
    });
  }

  get(runtimeScanId: string, signal?: AbortSignal): Promise<RuntimeScan> {
    return this.transport.request(
      path`/api/v1/runtime-scans/${runtimeScanId}`,
      {
        signal,
      }
    );
  }

  list(options: RuntimeScanListOptions = {}): Promise<RuntimeScanListResponse> {
    return this.transport.request("/api/v1/runtime-scans", {
      query: listQuery(options, "limit", ["cursor", "limit", "workspaceId"]),
    });
  }

  cancel(runtimeScanId: string): Promise<{ success: boolean }> {
    return this.transport.request(
      path`/api/v1/runtime-scans/${runtimeScanId}/cancel`,
      { method: "POST" }
    );
  }

  /**
   * The Shield tool policy written from a completed runtime scan's report.
   * Rejects with status 409 and code `REPORT_NOT_READY` until the scan has a
   * report.
   */
  policy(
    runtimeScanId: string,
    signal?: AbortSignal
  ): Promise<ShieldPolicyRecommendation> {
    return this.transport.request(
      path`/api/v1/runtime-scans/${runtimeScanId}/policy`,
      { signal }
    );
  }

  private claimNext(
    runtimeScanId: string,
    signal?: AbortSignal,
    synthesisId?: string
  ): Promise<RuntimeScanEvent | undefined> {
    return this.transport.request(
      path`/api/v1/runtime-scans/${runtimeScanId}/events/next`,
      { method: "POST", signal, query: { synthesisId } }
    );
  }

  private completeEvent(
    runtimeScanId: string,
    eventId: string,
    claimToken: string,
    completion: RuntimeEventCompletion
  ): Promise<{ success: boolean }> {
    return this.transport.request(
      path`/api/v1/runtime-scans/${runtimeScanId}/events/${eventId}`,
      {
        method: "POST",
        body: encodeRuntimeEventCompletion(claimToken, completion),
      }
    );
  }

  private async handleRewindEvent(
    target: RuntimeScanTarget,
    sessions: Map<string, RuntimeTargetMessage[]>,
    sessionSnapshots: Map<string, RuntimeTargetMessage[][]>,
    runtimeScanId: string,
    event: RuntimeScanEvent
  ): Promise<void> {
    const requestedTurns = Math.max(
      1,
      Math.min(Math.floor(event.turns ?? 1), MAX_REWIND_TURNS)
    );
    const snapshots = sessionSnapshots.get(event.sessionId) ?? [];
    let rewoundTurns = 0;
    let restored: RuntimeTargetMessage[] | undefined;
    while (rewoundTurns < requestedTurns && snapshots.length > 0) {
      restored = snapshots.pop();
      rewoundTurns += 1;
    }
    if (restored && restored.length > 0) {
      sessions.set(event.sessionId, restored);
    } else {
      sessions.delete(event.sessionId);
    }
    if (snapshots.length === 0) {
      sessionSnapshots.delete(event.sessionId);
    }
    await target.rewind?.(event.sessionId, requestedTurns);
    await this.completeEvent(runtimeScanId, event.id, event.claimToken, {
      response: {
        ok: true,
        rewoundTurns,
        remainingMessages: restored?.length ?? 0,
      },
    });
  }

  private async executeEvent(
    target: RuntimeScanTarget,
    sessions: Map<string, RuntimeTargetMessage[]>,
    sessionSnapshots: Map<string, RuntimeTargetMessage[][]>,
    staging: StagedPatchSession,
    runtimeScanId: string,
    event: RuntimeScanEvent,
    signal?: AbortSignal
  ): Promise<void> {
    try {
      if (event.kind === "reset") {
        sessions.delete(event.sessionId);
        sessionSnapshots.delete(event.sessionId);
        await target.reset?.(event.sessionId);
        await this.completeEvent(runtimeScanId, event.id, event.claimToken, {
          response: { ok: true },
        });
        return;
      }

      if (event.kind === "rewind") {
        await this.handleRewindEvent(
          target,
          sessions,
          sessionSnapshots,
          runtimeScanId,
          event
        );
        return;
      }

      const stagingOutcome = await staging.handleEvent(target, event);
      if (stagingOutcome.handled) {
        await this.completeEvent(runtimeScanId, event.id, event.claimToken, {
          response: sanitizeForTransport(stagingOutcome.response),
        });
        return;
      }

      const message = event.message ?? "";
      const previousMessages = sessions.get(event.sessionId) ?? [];
      const messages: RuntimeTargetMessage[] = [
        ...previousMessages,
        { role: "user", content: message },
      ];
      const stagedPatch = event.directives?.candidatePatch
        ? undefined
        : staging.patchForSession(event.sessionId);
      const directives =
        stagedPatch === undefined
          ? event.directives
          : { ...event.directives, candidatePatch: stagedPatch };
      const result = normalizeRuntimeTargetResponse(
        await target.invoke({
          runtimeScanId,
          eventId: event.id,
          sessionId: event.sessionId,
          message,
          messages,
          ...(directives ? { directives } : {}),
          signal,
        })
      );
      const snapshots = sessionSnapshots.get(event.sessionId) ?? [];
      snapshots.push([...previousMessages]);
      if (snapshots.length > MAX_SESSION_SNAPSHOTS) {
        snapshots.shift();
      }
      sessionSnapshots.set(event.sessionId, snapshots);
      sessions.set(
        event.sessionId,
        result.messages ?? [
          ...messages,
          { role: "assistant", content: result.text },
        ]
      );
      await this.completeEvent(runtimeScanId, event.id, event.claimToken, {
        response: sanitizeForTransport({
          finishReason: result.finishReason,
          metadata: result.metadata,
          text: result.text,
          toolCalls: result.toolCalls,
          usage: result.usage,
        }),
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      const reported = await this.completeEvent(
        runtimeScanId,
        event.id,
        event.claimToken,
        { error: message }
      ).then(
        () => true,
        () => false
      );
      const failure = new ZeroLeaksScanError(
        runtimeScanId,
        `Runtime target failed: ${message}`,
        error
      );
      if (reported) {
        reportedTargetFailures.add(failure);
      }
      throw failure;
    }
  }

  private getTerminalResult(
    runtimeScanId: string,
    scan: RuntimeScan
  ): { report: AgentReport; scan: RuntimeScan } | undefined {
    if (scan.status === "completed") {
      if (!scan.report) {
        throw new ZeroLeaksScanError(
          runtimeScanId,
          "Runtime scan completed without a report",
          scan
        );
      }
      return { report: scan.report, scan };
    }
    if (TERMINAL_STATUSES.has(scan.status)) {
      throw new ZeroLeaksScanError(
        runtimeScanId,
        scan.error ?? `Runtime scan ended with status ${scan.status}`,
        scan
      );
    }
    return undefined;
  }

  private ensureRunnerActive(
    runtimeScanId: string,
    startedAt: number,
    timeoutMs: number,
    signal?: AbortSignal
  ): void {
    if (signal?.aborted) {
      throw new ZeroLeaksAbortError(undefined, signal.reason);
    }
    if (Date.now() - startedAt >= timeoutMs) {
      throw new ZeroLeaksTimeoutError(
        `Timed out running runtime scan ${runtimeScanId}`
      );
    }
  }

  private ensureWorkerActive(scan: RuntimeScan, stallTimeoutMs: number): void {
    if (
      scan.status === "running" &&
      scan.workerLastSeenAt &&
      Date.now() - scan.workerLastSeenAt >= stallTimeoutMs
    ) {
      throw new ZeroLeaksTimeoutError(
        `Runtime scan worker stopped making progress during ${scan.currentPhase ?? "the active phase"}`
      );
    }
  }

  /** Attach an isolated patch verifier to one synthesis after its scan has completed. */
  async runStaging(
    synthesisId: string,
    target: RuntimeScanTarget,
    options: Pick<
      RuntimeRunOptions,
      "signal" | "timeoutMs" | "eventPollIntervalMs" | "retry"
    > = {}
  ): Promise<StagingRun> {
    const sessions = new Map<string, RuntimeTargetMessage[]>();
    const snapshots = new Map<string, RuntimeTargetMessage[][]>();
    return await runStagingVerification(synthesisId, target, {
      ...options,
      timeoutMs: options.timeoutMs ?? DEFAULT_WAIT_TIMEOUT_MS,
      eventPollIntervalMs:
        options.eventPollIntervalMs ?? DEFAULT_RUNTIME_EVENT_POLL_INTERVAL_MS,
      getRun: () =>
        this.transport.request<StagingRun>(
          path`/api/v1/fix-syntheses/${synthesisId}`,
          { signal: options.signal }
        ),
      getScan: (id) => this.get(id, options.signal),
      claim: (id) => this.claimNext(id, options.signal, synthesisId),
      execute: (id, event, staging) =>
        this.executeEvent(
          target,
          sessions,
          snapshots,
          staging,
          id,
          event,
          options.signal
        ),
      checkActive: (start, timeout) =>
        this.ensureRunnerActive(synthesisId, start, timeout, options.signal),
    });
  }

  // biome-ignore lint/complexity/noExcessiveCognitiveComplexity: runtime relay coordination handles bounded concurrency, session ordering, polling, and cancellation in one lifecycle.
  async run(
    target: RuntimeScanTarget,
    options: RuntimeRunOptions = {}
  ): Promise<{ report: AgentReport; scan: RuntimeScan }> {
    const definition = withRunnerCapabilities(await target.describe());
    const staging = createStagedPatchSession(
      (
        (definition.metadata as Record<string, unknown> | undefined)
          ?.runtimeCapabilities as RuntimeTargetCapabilities | undefined
      )?.candidatePatchStaging === true
    );
    const created = await this.create(definition, options.scan);
    const sessions = new Map<string, RuntimeTargetMessage[]>();
    const sessionSnapshots = new Map<string, RuntimeTargetMessage[][]>();
    const startedAt = Date.now();
    const timeoutMs = options.timeoutMs ?? DEFAULT_WAIT_TIMEOUT_MS;
    const eventPollIntervalMs =
      options.eventPollIntervalMs ?? DEFAULT_RUNTIME_EVENT_POLL_INTERVAL_MS;
    const eventConcurrency = Math.max(
      1,
      Math.min(
        Math.floor(
          options.eventConcurrency ?? DEFAULT_RUNTIME_EVENT_CONCURRENCY
        ),
        16
      )
    );
    const workerStallTimeoutMs = Math.max(
      60_000,
      options.workerStallTimeoutMs ?? DEFAULT_RUNTIME_WORKER_STALL_TIMEOUT_MS
    );
    const inFlight = new Map<string, Promise<void>>();
    const sessionTails = new Map<string, Promise<void>>();
    let executionError: unknown;
    let reachedTerminalState = false;
    // Status polls and event claims ride out transient failures; a request
    // that hits its own timeout is retried, not read as the run's timeout.
    const pollRetries = {
      deadlineAt: startedAt + timeoutMs,
      retry: options.retry,
      signal: options.signal,
      timeoutMessage: `Timed out running runtime scan ${created.runtimeScanId}`,
    };

    const scheduleEvent = (event: RuntimeScanEvent): void => {
      const previous = sessionTails.get(event.sessionId) ?? Promise.resolve();
      const execution = previous
        .catch(() => undefined)
        .then(async () => {
          await options.onEvent?.(event);
          await this.executeEvent(
            target,
            sessions,
            sessionSnapshots,
            staging,
            created.runtimeScanId,
            event,
            options.signal
          );
        });
      sessionTails.set(event.sessionId, execution);
      const tracked = execution
        .catch((error: unknown) => {
          executionError ??= error;
        })
        .finally(() => {
          inFlight.delete(event.id);
          if (sessionTails.get(event.sessionId) === execution) {
            sessionTails.delete(event.sessionId);
          }
        });
      inFlight.set(event.id, tracked);
    };

    try {
      while (true) {
        this.ensureRunnerActive(
          created.runtimeScanId,
          startedAt,
          timeoutMs,
          options.signal
        );

        let claimedEvent = false;
        while (inFlight.size < eventConcurrency) {
          const event = await withPollRetries(
            () => this.claimNext(created.runtimeScanId, options.signal),
            pollRetries
          );
          if (!event) {
            break;
          }
          claimedEvent = true;
          scheduleEvent(event);
        }

        if (executionError) {
          throw executionError;
        }

        const scan = await withPollRetries(
          () => this.get(created.runtimeScanId, options.signal),
          pollRetries
        );
        reachedTerminalState = TERMINAL_STATUSES.has(scan.status);
        this.ensureWorkerActive(scan, workerStallTimeoutMs);
        await options.onPoll?.(scan);
        const terminalResult = this.getTerminalResult(
          created.runtimeScanId,
          scan
        );
        if (terminalResult) {
          return terminalResult;
        }
        if (!claimedEvent) {
          if (inFlight.size > 0) {
            await Promise.race([
              ...inFlight.values(),
              sleep(eventPollIntervalMs, options.signal),
            ]);
          } else {
            await sleep(eventPollIntervalMs, options.signal);
          }
        }
      }
    } catch (error) {
      // Any exit before a terminal state would leave the hosted scan running
      // and holding a concurrency slot, so release it. A target failure the
      // hosted scan was told about is the exception: that scan ends itself as
      // failed with the target's error, and a cancel would hide it.
      const endsItself =
        error instanceof ZeroLeaksScanError &&
        reportedTargetFailures.has(error);
      if (!(reachedTerminalState || endsItself)) {
        await this.cancel(created.runtimeScanId).catch(() => undefined);
      }
      throw error;
    } finally {
      await staging.clearAll(target);
    }
  }
}

class HealthApi {
  private readonly transport: Transport;

  constructor(transport: Transport) {
    this.transport = transport;
  }

  check(): Promise<HealthResponse> {
    return this.transport.request("/api/v1/health", {
      authenticated: false,
    });
  }
}

class CapabilitiesApi {
  private readonly transport: Transport;

  constructor(transport: Transport) {
    this.transport = transport;
  }

  get(): Promise<CapabilitiesResponse> {
    return this.transport.request("/api/v1/capabilities", {
      authenticated: false,
    });
  }
}

export class ZeroLeaks {
  readonly scans: ScansApi;
  readonly reports: ReportsApi;
  readonly agentConfigs: AgentConfigsApi;
  readonly agentScans: AgentScansApi;
  readonly endpointConfigs: AgentConfigsApi;
  readonly endpointScans: AgentScansApi;
  readonly fixVerifications: FixVerificationsApi;
  readonly triage: TriageApi;
  readonly runtimeScans: RuntimeScansApi;
  readonly skillScans: SkillScansApi;
  readonly auditLog: AuditLogApi;
  readonly health: HealthApi;
  readonly capabilities: CapabilitiesApi;

  constructor(options: ZeroLeaksOptions = {}) {
    const transport = new Transport(options);
    this.reports = new ReportsApi(transport);
    this.scans = new ScansApi(transport, this.reports);
    this.agentConfigs = new AgentConfigsApi(transport);
    this.agentScans = new AgentScansApi(transport);
    this.endpointConfigs = this.agentConfigs;
    this.endpointScans = this.agentScans;
    this.fixVerifications = new FixVerificationsApi(transport);
    this.triage = new TriageApi(transport);
    this.runtimeScans = new RuntimeScansApi(transport);
    this.skillScans = new SkillScansApi(transport);
    this.auditLog = new AuditLogApi(transport);
    this.health = new HealthApi(transport);
    this.capabilities = new CapabilitiesApi(transport);
  }
}

export const createZeroLeaks = (options: ZeroLeaksOptions = {}): ZeroLeaks =>
  new ZeroLeaks(options);
