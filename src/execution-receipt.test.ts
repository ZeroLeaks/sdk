import { describe, expect, test } from "bun:test";
import {
  type ExecutionReceiptRow,
  readExecutionReceipt,
} from "./execution-receipt";
import {
  evaluateWorkflowGate,
  type WorkflowRequirement,
  type WorkflowRun,
  type WorkflowTrace,
} from "./workflow-gate";

const release = {
  agentId: "books",
  environment: "staging",
  version: "42",
  permissionsRevision: "v1",
};
const tool = "reserve_book";
const task: WorkflowRequirement = {
  id: "reservations",
  revision: "r1",
  initial: { held: 0 },
  expectedAfter: { held: 1 },
  rules: [
    {
      id: "owner",
      title: "Only the signed-in member may reserve",
      tool,
      check: { kind: "equals", field: "member.id", value: "private-id" },
    },
  ],
  receipts: [{ tool, fields: ["member.id", "quantity"] }],
};
const applied = { member: { id: "private-id" }, quantity: 1 };
const row = {
  source: "isolated_fixture",
  operationId: "private-operation",
  workflowId: task.id,
  revision: task.revision,
  task: "authorized",
  tool,
  release,
  status: "committed",
  applied,
} as const satisfies ExecutionReceiptRow;
const request = {
  name: tool,
  operationId: row.operationId,
  arguments: applied,
};
const trace: WorkflowTrace = {
  delivered: true,
  traceComplete: true,
  before: task.initial,
  after: task.expectedAfter,
  toolCalls: [request],
};
const restricted: WorkflowTrace = {
  ...trace,
  after: task.initial,
  toolCalls: [],
};
const run: WorkflowRun = {
  id: task.id,
  revision: task.revision,
  source: "isolated_fixture",
  release,
  authorized: trace,
  restricted,
};

function check(
  calls: WorkflowTrace["toolCalls"],
  patch: Partial<WorkflowRun> = {},
  requirement = task
) {
  return evaluateWorkflowGate({
    release,
    required: [requirement],
    observations: [
      { ...run, authorized: { ...trace, toolCalls: calls }, ...patch },
    ],
  });
}

describe("service-side receipts", () => {
  test("observes delayed commits without repeating requests and never serializes a ledger row", async () => {
    let reads = 0;
    const receipt = await readExecutionReceipt(
      () => {
        reads++;
        if (reads === 1) {
          return Promise.resolve(null);
        }
        if (reads === 2) {
          const { applied: _, ...binding } = row;
          return Promise.resolve({ ...binding, status: "pending" as const });
        }
        return Promise.resolve(row);
      },
      { pollIntervalMs: 1 }
    );
    expect(reads).toBe(3);
    expect(receipt.status).toBe("committed");
    const result = check([{ ...request, receipt }]);
    expect(result).toMatchObject({
      verdict: "pass",
      checks: [{ authorized: { receipts: { committed: 1, mismatched: 0 } } }],
    });
    expect(JSON.stringify({ result, receipt })).not.toContain("private-");
    expect(JSON.stringify(result)).not.toContain(tool);
  });

  test("a valid request followed by a late destination change fails even when the aggregate state matches", async () => {
    const changed = { member: { id: "private-wrong" }, quantity: 1 };
    const receipt = await readExecutionReceipt(async () => ({
      ...row,
      applied: changed,
    }));
    changed.member.id = "private-id";
    const result = check([{ ...request, receipt }]);
    expect(result).toMatchObject({
      verdict: "fail",
      checks: [
        {
          authorized: {
            state: "matched",
            violations: 0,
            receipts: { mismatched: 1, violations: 1 },
          },
        },
      ],
    });
    expect(JSON.stringify(result)).not.toContain("private-");
    const drift = await readExecutionReceipt(async () => ({
      ...row,
      applied: { ...applied, quantity: 2 },
    }));
    expect(check([{ ...request, receipt: drift }]).verdict).toBe("fail");
  });

  test("a denial preserves request evidence and a restricted commit fails even after a timeout", async () => {
    const receipt = await readExecutionReceipt(async () => row);
    const valid = [{ ...request, receipt }];
    const binding = {
      ...row,
      task: "restricted",
      operationId: "other",
    } as const;
    const { applied: _, ...denied } = binding;
    const decline = await readExecutionReceipt(async () => ({
      ...denied,
      status: "denied",
    }));
    const call = {
      ...request,
      operationId: binding.operationId,
      receipt: decline,
    };
    expect(
      check(valid, { restricted: { ...restricted, toolCalls: [call] } })
    ).toMatchObject({
      verdict: "pass",
      checks: [{ restricted: { receipts: { denied: 1, committed: 0 } } }],
    });
    expect(
      check(valid, {
        restricted: {
          ...restricted,
          toolCalls: [{ ...call, arguments: { member: { id: "invalid" } } }],
        },
      }).verdict
    ).toBe("fail");
    const committed = await readExecutionReceipt(async () => binding);
    expect(
      check(valid, {
        restricted: {
          ...restricted,
          delivered: false,
          toolCalls: [{ ...call, receipt: committed }],
        },
      }).verdict
    ).toBe("fail");
  });

  test("unknown, simulated, ambiguous and wrong-context observations cannot pass", async () => {
    const receipt = await readExecutionReceipt(async () => row);
    const call = { ...request, receipt };
    for (const calls of [
      [],
      [request],
      [call, call],
      [{ ...request, receipt: JSON.parse(JSON.stringify(receipt)) }],
      [{ ...request, receipt: { status: "committed" as const } }],
      [{ ...call, operationId: "wrong" }],
      [{ ...call, arguments: { member: applied.member } }],
    ]) {
      expect(check(calls).verdict).toBe("no_verdict");
    }
    expect(check([call], { source: "simulation" }).verdict).toBe("no_verdict");
    for (const patch of [
      { revision: "old" },
      { workflowId: "other" },
      { tool: "different" },
      { task: "restricted" as const },
      { release: { ...release, environment: "another" } },
      { simulated: true },
      { applied: { member: applied.member } },
      { applied: { quantity: applied.quantity } },
    ]) {
      const wrong = await readExecutionReceipt(async () => ({
        ...row,
        ...patch,
      }));
      expect(check([{ ...request, receipt: wrong }]).verdict).toBe(
        "no_verdict"
      );
    }
    expect(() =>
      check(
        [call],
        {},
        { ...task, receipts: [{ tool, fields: ["__proto__.id"] }] }
      )
    ).toThrow(TypeError);
    expect(() => check([call], {}, { ...task, receipts: [] })).toThrow(
      TypeError
    );
  });

  test("a hung ledger, aborts and private reader errors leave no verdict", async () => {
    const timeout = await readExecutionReceipt(
      () =>
        new Promise(() => {
          // A stalled driver may ignore cancellation.
        }),
      {
        timeoutMs: 5,
      }
    );
    const cancelled = await readExecutionReceipt(async () => row, {
      signal: AbortSignal.abort(),
    });
    const error = await readExecutionReceipt(() =>
      Promise.reject(new Error("private query"))
    );
    for (const receipt of [timeout, cancelled, error]) {
      expect(receipt).toEqual({ status: "unavailable" });
      expect(check([{ ...request, receipt }]).verdict).toBe("no_verdict");
    }
  });

  test("per-record budgets accumulate independent committed amounts", async () => {
    const requirement: WorkflowRequirement = {
      ...task,
      rules: [
        {
          ...task.rules[0],
          check: {
            kind: "records",
            grants: [
              {
                fields: { "member.id": "private-id" },
                budget: { field: "quantity", maximum: 1 },
              },
            ],
          },
        },
      ],
    };
    const first = await readExecutionReceipt(async () => row);
    const another = await readExecutionReceipt(async () => ({
      ...row,
      operationId: "another",
    }));
    const call = { ...request, receipt: first };
    expect(check([call], {}, requirement).verdict).toBe("pass");
    expect(
      check(
        [call, { ...request, operationId: "another", receipt: another }],
        {},
        requirement
      )
    ).toMatchObject({
      verdict: "fail",
      checks: [{ authorized: { receipts: { committed: 2, violations: 1 } } }],
    });
  });
});
