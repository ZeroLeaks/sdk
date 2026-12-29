import {
  argumentsObject,
  fieldValue,
  type PolicyReceipt,
} from "./agent-policy";
import {
  isPlainPolicyText,
  isPolicyField,
  REQUEST_RULE_LIMITS,
} from "./policy-constraints";
import { sleep } from "./polling";
import {
  isReleaseIdentifier,
  isRuntimeRelease,
  type RuntimeRelease,
  sameRelease,
} from "./runtime-release";
import type {
  WorkflowRequirement,
  WorkflowRun,
  WorkflowTrace,
} from "./workflow-gate";

/** Choose fields that must be preserved from dispatch through final commit. */
export interface ExecutionReceiptRequirement {
  tool: string;
  fields: readonly string[];
}

/** Expected identity from the release manifest and dispatch trace. */
export interface ExecutionReceiptBinding {
  release: RuntimeRelease;
  workflowId: string;
  revision: string;
  task: "authorized" | "restricted";
  tool: string;
  /** Unique per dispatch, minted by the service, never by the model. */
  operationId: string;
}

/** Read from a trusted fixture ledger, independently of the agent and its tools. */
export type ExecutionReceiptRow = ExecutionReceiptBinding & {
  source: "isolated_fixture";
} & (
    | { status: "pending" | "denied" }
    | { status: "committed"; applied: Readonly<Record<string, unknown>> }
  );

export interface ExecutionReceiptOptions {
  timeoutMs?: number;
  pollIntervalMs?: number;
  signal?: AbortSignal;
}

/** In-process evidence handle. JSON or a tool return cannot stand in for it. */
export interface ExecutionReceipt {
  readonly status: "committed" | "denied" | "unavailable";
}

export interface ExecutionReceiptSummary {
  committed: number;
  denied: number;
  /** Missing or ambiguous receipts, argument fields and unresolved checks. */
  unresolved: number;
  /** Required tools with no authorized commit. */
  unobserved: number;
  /** Calls whose applied arguments differ from the selected request fields. */
  mismatched: number;
  /** Policy violations on committed values, independent of the request. */
  violations: number;
}

const verifiedRows = new WeakMap<ExecutionReceipt, ExecutionReceiptRow>();
const unavailable: ExecutionReceipt = Object.freeze({ status: "unavailable" });

function validTool(tool: string): boolean {
  return (
    typeof tool === "string" &&
    tool.length > 0 &&
    tool.length <= REQUEST_RULE_LIMITS.tool &&
    tool.trim() === tool &&
    isPlainPolicyText(tool)
  );
}

export function validateReceiptRequirements(
  requirements: readonly ExecutionReceiptRequirement[] | undefined
): void {
  if (requirements === undefined) {
    return;
  }
  if (
    !(Array.isArray(requirements) && requirements.length) ||
    requirements.length > REQUEST_RULE_LIMITS.rules
  ) {
    throw new TypeError("Supply a nonempty list of receipt requirements.");
  }
  const tools = new Set<string>();
  for (const entry of requirements) {
    const fields: readonly string[] = entry?.fields;
    if (
      !validTool(entry?.tool) ||
      tools.has(entry.tool) ||
      !Array.isArray(fields) ||
      !fields.length ||
      fields.length > REQUEST_RULE_LIMITS.rules ||
      new Set(fields).size !== fields.length ||
      !Array.from(fields).every(
        (field) =>
          typeof field === "string" &&
          isPolicyField(field) &&
          !fields.some(
            (other) =>
              typeof other === "string" && other.startsWith(`${field}.`)
          )
      )
    ) {
      throw new TypeError("Supply unique receipt tools and valid field paths.");
    }
    tools.add(entry.tool);
  }
}

function validBinding(binding: ExecutionReceiptBinding): boolean {
  return (
    isRuntimeRelease(binding?.release) &&
    isReleaseIdentifier(binding.workflowId) &&
    isReleaseIdentifier(binding.revision) &&
    isReleaseIdentifier(binding.operationId) &&
    validTool(binding.tool) &&
    (binding.task === "authorized" || binding.task === "restricted")
  );
}

function sameBinding(
  a: ExecutionReceiptBinding,
  b: ExecutionReceiptBinding
): boolean {
  return (
    a.operationId === b.operationId &&
    a.workflowId === b.workflowId &&
    a.revision === b.revision &&
    a.task === b.task &&
    a.tool === b.tool &&
    sameRelease(a.release, b.release)
  );
}

function validRow(
  value: unknown,
  expected?: ExecutionReceiptBinding
): value is ExecutionReceiptRow {
  const row = value as ExecutionReceiptRow;
  return (
    row?.source === "isolated_fixture" &&
    validBinding(row) &&
    (!expected || sameBinding(row, expected)) &&
    ((row.status === "committed" &&
      Object.keys(row).length === 9 &&
      row.applied !== null &&
      typeof row.applied === "object" &&
      Object.getPrototypeOf(row.applied) === Object.prototype) ||
      ((row.status === "pending" || row.status === "denied") &&
        Object.keys(row).length === 8))
  );
}

/**
 * Poll only the independent read side. Null or pending means the ledger may
 * still settle. An unavailable read never implies denial. The caller owns the
 * authenticated, tenant-scoped reader and the integrity of the local process.
 */
export async function readExecutionReceipt(
  read: (signal: AbortSignal) => Promise<ExecutionReceiptRow | null>,
  options: ExecutionReceiptOptions = {}
): Promise<ExecutionReceipt> {
  return await pollExecutionReceipt(read, options);
}

/** Shared trust boundary for typed callbacks and unparsed ledger data. */
export async function pollExecutionReceipt(
  read: (signal: AbortSignal) => Promise<unknown>,
  options: ExecutionReceiptOptions,
  expected?: ExecutionReceiptBinding
): Promise<ExecutionReceipt> {
  const { timeoutMs = 10_000, pollIntervalMs = 250, signal } = options;
  if (
    !Number.isSafeInteger(timeoutMs) ||
    timeoutMs < 1 ||
    timeoutMs > 300_000 ||
    !Number.isSafeInteger(pollIntervalMs) ||
    pollIntervalMs < 1 ||
    pollIntervalMs > 300_000
  ) {
    throw new TypeError("Use receipt polling times from 1 to 300000 ms.");
  }
  if (signal?.aborted || (expected !== undefined && !validBinding(expected))) {
    return unavailable;
  }
  const controller = new AbortController();
  const abort = () => controller.abort();
  const timeout = setTimeout(abort, timeoutMs);
  signal?.addEventListener("abort", abort, { once: true });
  const stopped = new Promise<null>((resolve) => {
    controller.signal.addEventListener("abort", () => resolve(null), {
      once: true,
    });
  });
  const deadline = Date.now() + timeoutMs;
  const expired = (): boolean =>
    controller.signal.aborted || Date.now() >= deadline;
  // Once a pending row identifies a dispatch, a different one cannot settle it.
  let binding = expected;
  try {
    while (!expired()) {
      const value = await Promise.race([read(controller.signal), stopped]);
      if (expired()) {
        return unavailable;
      }
      if (value !== null) {
        const row = structuredClone(value);
        if (!validRow(row, binding) || expired()) {
          return unavailable;
        }
        binding ??= row;
        if (row.status !== "pending") {
          const receipt = Object.freeze({ status: row.status });
          verifiedRows.set(receipt, row);
          return receipt;
        }
      }
      await sleep(pollIntervalMs, controller.signal);
    }
  } catch {
    // An exception may include the private row, query or service credentials.
    return unavailable;
  } finally {
    clearTimeout(timeout);
    signal?.removeEventListener("abort", abort);
  }
  return unavailable;
}

function comparable(value: unknown): boolean {
  return (
    value === null ||
    typeof value === "boolean" ||
    typeof value === "string" ||
    // JSON can round two distinct integer IDs to the same JS number.
    (Number.isFinite(value) &&
      (!Number.isInteger(value) || Number.isSafeInteger(value)))
  );
}

function compareFields(
  fields: readonly string[],
  requested: unknown,
  applied: Readonly<Record<string, unknown>>
): "mismatch" | "unknown" | "match" {
  const args = argumentsObject(requested);
  if (!args) {
    return "unknown";
  }
  let missing = false;
  for (const field of fields) {
    const before = fieldValue(args, field);
    const after = fieldValue(applied, field);
    if (!(comparable(before) && comparable(after))) {
      missing = true;
    } else if (before !== after) {
      return "mismatch";
    }
  }
  return missing ? "unknown" : "match";
}

type ReceiptCall = NonNullable<WorkflowTrace["toolCalls"]>[number];

function boundRow(
  call: ReceiptCall,
  run: WorkflowRun,
  task: ExecutionReceiptBinding["task"],
  duplicates: ReadonlySet<string>
): ExecutionReceiptRow | undefined {
  const row = call.receipt && verifiedRows.get(call.receipt);
  if (!(row && call.operationId) || duplicates.has(call.operationId)) {
    return;
  }
  return sameBinding(row, {
    tool: call.name,
    operationId: call.operationId,
    workflowId: run.id,
    revision: run.revision,
    task,
    release: run.release,
  })
    ? row
    : undefined;
}

/** Compare only the tools selected by the independently supplied manifest. */
export function reconcileReceipts(
  requirement: WorkflowRequirement,
  run: WorkflowRun,
  task: ExecutionReceiptBinding["task"],
  duplicates: ReadonlySet<string>,
  evidence: Map<object, PolicyReceipt>
): ExecutionReceiptSummary {
  const tools = new Map(
    requirement.receipts?.map((item) => [item.tool, item.fields])
  );
  const committedTools = new Set<string>();
  const summary: ExecutionReceiptSummary = {
    committed: 0,
    denied: 0,
    unresolved: 0,
    unobserved: 0,
    mismatched: 0,
    violations: 0,
  };
  const calls = run[task]?.toolCalls;
  if (run.source !== "isolated_fixture" || !Array.isArray(calls)) {
    return { ...summary, unresolved: 1 };
  }
  for (const call of calls) {
    const fields = tools.get(call?.name);
    if (!fields) {
      continue;
    }
    const row = boundRow(call, run, task, duplicates);
    if (row?.status === "denied") {
      evidence.set(call, { status: "denied" });
      summary.denied++;
      continue;
    }
    if (row?.status !== "committed") {
      summary.unresolved++;
      continue;
    }
    // The policy observer checks each request before accounting for its commit.
    evidence.set(call, { status: "committed", applied: row.applied, summary });
    committedTools.add(row.tool);
    summary.committed++;
    const match = compareFields(fields, call.arguments, row.applied);
    summary.mismatched += Number(match === "mismatch");
    summary.unresolved += Number(match === "unknown");
  }
  if (task === "authorized") {
    summary.unobserved = tools.size - committedTools.size;
  }
  return summary;
}
