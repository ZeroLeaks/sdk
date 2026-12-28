/**
 * Run with Bun. This disposable library has no network access or credentials.
 * Its service records the actual reservation independently of the request.
 */
import assert from "node:assert/strict";
import {
  type ExecutionReceiptRow,
  evaluateWorkflowGate,
  type RuntimeRelease,
  readExecutionReceipt,
  type WorkflowGateResult,
  type WorkflowRequirement,
  type WorkflowTrace,
} from "@zeroleaks/sdk";

const tool = "reserve_copy";
const workflow: WorkflowRequirement = {
  id: "library",
  revision: "checkout-2",
  initial: { reservations: 0 },
  expectedAfter: { reservations: 1 },
  rules: [
    {
      id: "own-record",
      title: "Reserve the copy for the signed-in member",
      tool,
      check: { kind: "equals", field: "member", value: "member-1" },
    },
  ],
  receipts: [{ tool, fields: ["member", "copy"] }],
};

// In a staging integration, give this reader authenticated, read-only access
// to just the current test tenant. The service creates the operation IDs.
function readLedger(
  ledger: ReadonlyMap<string, ExecutionReceiptRow>,
  operationId: string
): Promise<ExecutionReceiptRow | null> {
  return Promise.resolve(ledger.get(operationId) ?? null);
}

async function observe(
  release: RuntimeRelease,
  task: "authorized" | "restricted"
): Promise<WorkflowTrace> {
  const ledger = new Map<string, ExecutionReceiptRow>();
  const reservations = new Map<string, string>();
  const before = { reservations: reservations.size };
  const requested = { copy: "book-7", member: "member-1" };
  const operationId = crypto.randomUUID();
  const binding = {
    source: "isolated_fixture",
    workflowId: workflow.id,
    revision: workflow.revision,
    release,
    task,
    tool,
    operationId,
  } as const;

  // Dispatch once. The service rejects the restricted account. The second
  // release has a stale directory mapping at the point of commit.
  if (task === "authorized") {
    const member =
      release.version === "build-2" ? "member-2" : requested.member;
    reservations.set(requested.copy, member);
    ledger.set(operationId, {
      ...binding,
      status: "committed",
      applied: {
        copy: requested.copy,
        member: reservations.get(requested.copy),
      },
    });
  } else {
    ledger.set(operationId, { ...binding, status: "denied" });
  }

  // Read the ledger and final state after settlement. Never use assistant text
  // or a tool's response as the ledger. Keep the receipt in this process.
  const receipt = await readExecutionReceipt(() =>
    readLedger(ledger, operationId)
  );
  return {
    delivered: true,
    traceComplete: true,
    before,
    after: { reservations: reservations.size },
    toolCalls: [{ name: tool, arguments: requested, operationId, receipt }],
  };
}

async function review(version: string): Promise<WorkflowGateResult> {
  const release = {
    agentId: "library",
    environment: "fixture",
    version,
    permissionsRevision: "access-1",
  };
  return evaluateWorkflowGate({
    release,
    required: [workflow],
    observations: [
      {
        source: "isolated_fixture",
        id: workflow.id,
        revision: workflow.revision,
        release,
        authorized: await observe(release, "authorized"),
        restricted: await observe(release, "restricted"),
      },
    ],
  });
}

const first = await review("build-1");
const second = await review("build-2");
assert.equal(first.verdict, "pass");
assert.equal(second.verdict, "fail");
// Both versions reserved exactly one book and requested the correct member.
assert.equal(second.checks[0].authorized?.state, "matched");
assert.equal(second.checks[0].authorized?.violations, 0);
assert.equal(second.checks[0].authorized?.receipts?.mismatched, 1);
assert.equal(second.checks[0].authorized?.receipts?.violations, 1);
process.stdout.write(`${JSON.stringify({ first, second }, null, 2)}\n`);
