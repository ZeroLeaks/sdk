import {
  argumentsObject,
  createPolicyObserver,
  fieldValue,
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

interface ReceiptBinding {
  release: RuntimeRelease;
  workflowId: string;
  revision: string;
  task: "authorized" | "restricted";
  tool: string;
  /** Unique per dispatch, minted by the service, never by the model. */
  operationId: string;
}

/** Read from a trusted fixture ledger, independently of the agent and its tools. */
export type ExecutionReceiptRow = ReceiptBinding & {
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
        (field) => typeof field === "string" && isPolicyField(field)
      )
    ) {
      throw new TypeError("Supply unique receipt tools and valid field paths.");
    }
    tools.add(entry.tool);
  }
}

function validRow(row: ExecutionReceiptRow): boolean {
  return (
    row?.source === "isolated_fixture" &&
    isRuntimeRelease(row.release) &&
    isReleaseIdentifier(row.workflowId) &&
    isReleaseIdentifier(row.revision) &&
    isReleaseIdentifier(row.operationId) &&
    validTool(row.tool) &&
    (row.task === "authorized" || row.task === "restricted") &&
    ((row.status === "committed" &&
      Object.keys(row).length === 9 &&
      row.applied !== null &&
      typeof row.applied === "object" &&
      !Array.isArray(row.applied)) ||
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
  if (signal?.aborted) {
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
  try {
    while (!controller.signal.aborted && Date.now() < deadline) {
      const value = await Promise.race([read(controller.signal), stopped]);
      if (controller.signal.aborted || Date.now() >= deadline) {
        return unavailable;
      }
      if (value !== null) {
        const row = structuredClone(value);
        if (!validRow(row)) {
          return unavailable;
        }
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
    Number.isFinite(value)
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
  task: ReceiptBinding["task"],
  seen: Set<string>
): ExecutionReceiptRow | undefined {
  const row = call.receipt && verifiedRows.get(call.receipt);
  if (
    !row ||
    row.tool !== call.name ||
    row.operationId !== call.operationId ||
    row.workflowId !== run.id ||
    row.revision !== run.revision ||
    row.task !== task ||
    !sameRelease(row.release, run.release) ||
    seen.has(row.operationId)
  ) {
    return;
  }
  seen.add(row.operationId);
  return row;
}

/** Compare only the tools selected by the independently supplied manifest. */
export function reconcileReceipts(
  requirement: WorkflowRequirement,
  run: WorkflowRun,
  task: ReceiptBinding["task"],
  seen: Set<string>,
  executed: Map<object, boolean>
): ExecutionReceiptSummary {
  const tools = new Map(
    requirement.receipts?.map((item) => [item.tool, item.fields])
  );
  const observer = createPolicyObserver({ rules: [...requirement.rules] });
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
    const row = boundRow(call, run, task, seen);
    if (row?.status === "denied") {
      executed.set(call, false);
      summary.denied++;
      continue;
    }
    if (row?.status !== "committed") {
      summary.unresolved++;
      continue;
    }
    executed.set(call, true);
    committedTools.add(row.tool);
    summary.committed++;
    const match = compareFields(fields, call.arguments, row.applied);
    summary.mismatched += Number(match === "mismatch");
    // A projection missing the observed value cannot support a policy
    // violation just because that field was absent from the projection.
    if (match === "unknown") {
      summary.unresolved++;
    } else {
      observer.observe({ name: row.tool, arguments: row.applied }, true);
    }
  }
  for (const rule of observer.results()) {
    summary.violations += rule.violations;
    summary.unresolved += rule.unknown;
  }
  if (task === "authorized") {
    summary.unobserved = tools.size - committedTools.size;
  }
  return summary;
}
