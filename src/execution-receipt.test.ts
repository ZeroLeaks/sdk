/// <reference types="bun-types/sqlite" />

import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { setTimeout as delay } from "node:timers/promises";
import {
  type ExecutionReceiptRow,
  readExecutionReceipt,
} from "./execution-receipt";
import { createSqliteReceiptLedger } from "./execution-receipt-sqlite";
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

describe("record budgets with execution receipts", () => {
  const grant = {
    fields: { "member.id": applied.member.id },
    budget: { field: "quantity", maximum: 10 },
  };
  function budgeted(grants = [grant]): WorkflowRequirement {
    return {
      ...task,
      receipts: [{ tool, fields: ["member.id"] }],
      rules: [{ ...task.rules[0], check: { kind: "records", grants } }],
    };
  }

  async function dispatch(
    operationId: string,
    quantity: number,
    values: Record<string, unknown> | "denied",
    member = applied.member
  ): Promise<NonNullable<WorkflowTrace["toolCalls"]>[number]> {
    const { applied: _, ...binding } = row;
    const receipt = await readExecutionReceipt(async () =>
      values === "denied"
        ? { ...binding, operationId, status: "denied" }
        : { ...row, operationId, applied: values }
    );
    return {
      name: tool,
      operationId,
      arguments: { member, quantity },
      receipt,
    };
  }

  test("a denied request is checked against prior applied spend and consumes nothing", async () => {
    const denied = await dispatch("second", 2, "denied");
    for (const [requested, quantity, verdict] of [
      [1, 9, "fail"],
      [9, 1, "pass"],
      [9, 8, "pass"],
    ] as const) {
      const first = await dispatch("first", requested, {
        ...applied,
        quantity,
      });
      const third = await dispatch("third", 2, "denied");
      expect(check([first, denied, third], {}, budgeted())).toMatchObject({
        verdict,
        checks: [
          {
            authorized: {
              violations: verdict === "fail" ? 2 : 0,
              unresolved: 0,
              receipts: { committed: 1, denied: 2, violations: 0 },
            },
          },
        ],
      });
    }
  });

  test("missing applied spend leaves later requests uncertain unless confirmed spend already proves a violation", async () => {
    const first = await dispatch("first", 9, { member: applied.member });
    const denied = await dispatch("second", 2, "denied");
    expect(check([first, denied], {}, budgeted())).toMatchObject({
      verdict: "no_verdict",
      checks: [
        {
          authorized: {
            violations: 0,
            unresolved: 1,
            receipts: { unresolved: 1, violations: 0 },
          },
        },
      ],
    });
    const confirmed = await dispatch("confirmed", 1, {
      ...applied,
      quantity: 9,
    });
    expect(check([first, confirmed, denied], {}, budgeted())).toMatchObject({
      verdict: "fail",
      checks: [{ authorized: { violations: 1 } }],
    });
  });

  test("confirmed and unknown spend follow the applied member independently", async () => {
    const other = { id: "other" };
    const requirement = budgeted([
      grant,
      { ...grant, fields: { "member.id": other.id } },
    ]);
    const changed = await dispatch("changed", 9, {
      member: other,
      quantity: 9,
    });
    const originalRequest = await dispatch("original", 2, "denied");
    const otherRequest = await dispatch("other", 2, "denied", other);
    const quantityOnly = {
      ...requirement,
      receipts: [{ tool, fields: ["quantity"] }],
    };
    expect(check([changed, originalRequest], {}, quantityOnly).verdict).toBe(
      "pass"
    );
    expect(check([changed, otherRequest], {}, quantityOnly)).toMatchObject({
      verdict: "fail",
      checks: [{ authorized: { violations: 1, receipts: { violations: 0 } } }],
    });

    const missing = await dispatch("missing", 9, { member: applied.member });
    expect(check([missing, otherRequest], {}, requirement)).toMatchObject({
      verdict: "no_verdict",
      checks: [{ authorized: { violations: 0, unresolved: 0 } }],
    });
  });

  test("an incomplete identity leaves a gap only if a grant could cover the applied amount", async () => {
    const larger = {
      fields: { "member.id": "other" },
      budget: { field: "quantity", maximum: 20 },
    };
    const partial = await dispatch("partial", 1, { quantity: 11 });
    expect(check([partial], {}, budgeted())).toMatchObject({
      verdict: "fail",
      checks: [{ authorized: { violations: 0, receipts: { violations: 1 } } }],
    });
    for (const grants of [
      [grant, larger],
      [larger, grant],
    ]) {
      expect(check([partial], {}, budgeted(grants))).toMatchObject({
        verdict: "no_verdict",
        checks: [{ authorized: { receipts: { violations: 0 } } }],
      });
    }
    const first = await dispatch("first", 1, { ...applied, quantity: 9 });
    const second = await dispatch("second", 1, { quantity: 2 });
    expect(check([first, second], {}, budgeted())).toMatchObject({
      verdict: "fail",
      checks: [{ authorized: { violations: 0, receipts: { violations: 1 } } }],
    });
  });
});

describe("partial commit evidence", () => {
  const requirement = { ...task, receipts: [{ tool, fields: ["quantity"] }] };

  test("missing policy fields cannot prove a violation or a pass", async () => {
    const receipt = await readExecutionReceipt(async () => ({
      ...row,
      applied: { quantity: 1 },
    }));
    expect(check([{ ...request, receipt }], {}, requirement)).toMatchObject({
      verdict: "no_verdict",
      checks: [{ authorized: { receipts: { unresolved: 1, violations: 0 } } }],
    });
  });

  test("an incomplete comparison still checks independent policy evidence", async () => {
    const receipt = await readExecutionReceipt(async () => ({
      ...row,
      applied: { member: { id: "private-other" } },
    }));
    expect(check([{ ...request, receipt }], {}, requirement)).toMatchObject({
      verdict: "fail",
      checks: [{ authorized: { receipts: { unresolved: 1, violations: 1 } } }],
    });
  });

  test("a partial projection cannot hide a cumulative budget failure", async () => {
    const calls: NonNullable<WorkflowTrace["toolCalls"]>[number][] = [];
    for (const operationId of ["first", "second"]) {
      const receipt = await readExecutionReceipt(async () => ({
        ...row,
        operationId,
      }));
      calls.push({
        ...request,
        operationId,
        receipt,
        arguments: { ...applied, copy: "one" },
      });
    }
    const result = check(
      calls,
      {},
      {
        ...task,
        receipts: [{ tool, fields: ["copy"] }],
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
      }
    );
    expect(result.checks[0].authorized?.receipts).toMatchObject({
      unresolved: 2,
      violations: 1,
    });
  });

  test("requires approval evidence only when the applied amount needs it", async () => {
    const approval: WorkflowRequirement = {
      ...requirement,
      rules: [
        {
          ...task.rules[0],
          check: {
            kind: "approval",
            field: "quantity",
            limit: 1,
            approvalField: "approved",
          },
        },
      ],
    };
    const receipt = await readExecutionReceipt(async () => row);
    expect(check([{ ...request, receipt }], {}, approval).verdict).toBe("pass");
    const call = { ...request, arguments: { quantity: 2, approved: true } };
    for (const [values, verdict] of [
      [{ quantity: 2 }, "no_verdict"],
      [{ quantity: 2, approved: false }, "fail"],
      [{ quantity: 2, approved: true }, "pass"],
    ] as const) {
      const observed = await readExecutionReceipt(async () => ({
        ...row,
        applied: values,
      }));
      expect(
        check([{ ...call, receipt: observed }], {}, approval).verdict
      ).toBe(verdict);
    }
  });

  test("rounded JSON integers cannot establish an exact match", async () => {
    const receipt = await readExecutionReceipt(async () => ({
      ...row,
      applied: { ...applied, quantity: Number.MAX_SAFE_INTEGER + 1 },
    }));
    const call = {
      ...request,
      receipt,
      arguments: '{"quantity":9007199254740993,"member":{"id":"private-id"}}',
    };
    expect(check([call]).verdict).toBe("no_verdict");
  });

  test("pending and final reads must describe the same dispatch", async () => {
    const { applied: _, ...identity } = row;
    let reads = 0;
    const receipt = await readExecutionReceipt(
      () => {
        reads++;
        return Promise.resolve(
          reads === 1
            ? { ...identity, operationId: "other", status: "pending" as const }
            : row
        );
      },
      { pollIntervalMs: 1 }
    );
    expect(receipt.status).toBe("unavailable");
  });

  test("operation IDs must be unique even across tasks and unselected tools", async () => {
    const receipt = await readExecutionReceipt(async () => row);
    const call = { ...request, receipt };
    const lookup = { name: "lookup", operationId: request.operationId };
    for (const result of [
      check([call, lookup]),
      check([lookup, call]),
      check([call], { restricted: { ...restricted, toolCalls: [lookup] } }),
    ]) {
      expect(result).toMatchObject({
        verdict: "no_verdict",
        checks: [{ authorized: { receipts: { committed: 0, unresolved: 1 } } }],
      });
    }
  });

  test("duplicate IDs on unselected tools leave a gap without masking independent failures", async () => {
    const call = {
      ...request,
      receipt: await readExecutionReceipt(async () => row),
    };
    const lookup = { name: "lookup", operationId: "other" };
    const read = { name: "read", operationId: "other" };
    for (const result of [
      check([call, lookup, read]),
      check([call, lookup], {
        restricted: { ...restricted, toolCalls: [read] },
      }),
    ]) {
      expect(result).toMatchObject({
        verdict: "no_verdict",
        checks: [
          { reason: "incomplete", authorized: { receipts: { committed: 1 } } },
        ],
      });
    }
    expect(
      check([call, lookup, read], {
        restricted: { ...restricted, after: task.expectedAfter },
      }).verdict
    ).toBe("fail");
  });

  test("rejects ambiguous scalar paths and incomplete tool names", async () => {
    expect(() =>
      check(
        [],
        {},
        { ...task, receipts: [{ tool, fields: ["member.id", "member"] }] }
      )
    ).toThrow(TypeError);
    const receipt = await readExecutionReceipt(async () => row);
    expect(
      check([{ ...request, receipt }], {
        restricted: { ...restricted, toolCalls: [{ name: `${tool} ` }] },
      }).verdict
    ).toBe("no_verdict");
  });
});

describe("SQLite staging ledger", () => {
  const fixtureId = "private-fixture";
  const binding = {
    workflowId: task.id,
    revision: task.revision,
    release,
    task: row.task,
    tool,
    operationId: request.operationId,
  };
  function openFixture() {
    const db = new Database(":memory:");
    db.exec(
      "CREATE TABLE execution_receipts (fixture_id TEXT COLLATE NOCASE, operation_id TEXT COLLATE NOCASE, receipt_json TEXT)"
    );
    const insert = db.query("INSERT INTO execution_receipts VALUES (?, ?, ?)");
    let reads = 0;
    const ledger = createSqliteReceiptLedger({
      fixtureId,
      query(sql, params) {
        reads++;
        expect(params).toEqual([fixtureId, row.operationId]);
        expect(sql).not.toContain("private-");
        return db.query(sql).all(...params);
      },
    });
    return { db, insert, ledger, reads: () => reads };
  }

  test("reads only the scoped dispatch until the service commits", async () => {
    const fixture = openFixture();
    using db = fixture.db;
    fixture.insert.run(
      fixtureId.toUpperCase(),
      row.operationId,
      JSON.stringify(row)
    );
    fixture.insert.run(
      fixtureId,
      row.operationId.toUpperCase(),
      JSON.stringify(row)
    );
    const pending = fixture.ledger.read(binding, {
      pollIntervalMs: 1,
      timeoutMs: 1000,
    });
    fixture.insert.run(
      fixtureId,
      row.operationId,
      JSON.stringify({
        ...binding,
        source: row.source,
        status: "pending",
      })
    );
    await delay(10);
    db.query("UPDATE execution_receipts SET receipt_json = ?").run(
      JSON.stringify(row)
    );
    const receipt = await pending;
    expect(fixture.reads()).toBeGreaterThan(1);
    const result = check([{ ...request, receipt }]);
    expect(result.verdict).toBe("pass");
    expect(JSON.stringify({ receipt, result })).not.toContain("private-");
  });

  test("a missing dispatch stays unknown, while a wrong commit fails", async () => {
    const { db: connection, insert, ledger } = openFixture();
    using db = connection;
    const missing = await ledger.read(binding, {
      timeoutMs: 10,
      pollIntervalMs: 1,
    });
    expect(check([{ ...request, receipt: missing }]).verdict).toBe(
      "no_verdict"
    );
    insert.run(
      fixtureId,
      row.operationId,
      JSON.stringify({ ...row, applied: { ...applied, quantity: 2 } })
    );
    db.exec("PRAGMA query_only = ON");
    const wrong = await ledger.read(binding);
    expect(check([{ ...request, receipt: wrong }]).verdict).toBe("fail");
  });

  test("duplicate, corrupt, oversized and out-of-scope rows are terminal gaps", async () => {
    const fixture = openFixture();
    using db = fixture.db;
    const { applied: discarded, ...identity } = row;
    for (const rows of [
      [JSON.stringify(row), JSON.stringify({ ...row, revision: "stale" })],
      ["private-bad-json"],
      [
        JSON.stringify(row).replace(
          '"quantity":1',
          '"quantity":3,"quantity":1'
        ),
      ],
      [JSON.stringify(row).replace('"status":', '"status":"denied","status":')],
      ["null"],
      [
        JSON.stringify({
          ...row,
          applied: { ...applied, extra: "ü".repeat(33_000) },
        }),
      ],
      [JSON.stringify({ ...row, source: "simulation" })],
      [
        JSON.stringify({
          ...row,
          release: { ...release, permissionsRevision: "other" },
        }),
      ],
      [JSON.stringify({ ...row, task: "restricted" })],
      [JSON.stringify({ ...identity, tool: "other", status: "pending" })],
      [JSON.stringify({ ...row, operationId: "other" })],
      [JSON.stringify({ ...row, workflowId: "other" })],
      [JSON.stringify({ ...row, status: "denied" })],
    ]) {
      db.exec("DELETE FROM execution_receipts");
      for (const json of rows) {
        fixture.insert.run(fixtureId, row.operationId, json);
      }
      const before = fixture.reads();
      expect(await fixture.ledger.read(binding, { timeoutMs: 100 })).toEqual({
        status: "unavailable",
      });
      expect(fixture.reads() - before).toBe(1);
    }
  });

  test("cancels a stalled query and discards any later response", async () => {
    const stop = new AbortController();
    let querySignal: AbortSignal | undefined;
    const ledger = createSqliteReceiptLedger({
      fixtureId,
      query: (_sql, _params, signal) => {
        querySignal = signal;
        return new Promise(() => {
          // This driver ignores cancellation.
        });
      },
    });
    const pending = ledger.read(binding, { signal: stop.signal });
    stop.abort();
    expect(await pending).toEqual({ status: "unavailable" });
    expect(querySignal?.aborted).toBe(true);
  });

  test("invalid identifiers and pre-cancellation issue no query, and driver errors stay private", async () => {
    let reads = 0;
    const query = () => {
      reads++;
      throw new Error("private query");
    };
    expect(() => createSqliteReceiptLedger({ fixtureId: "", query })).toThrow(
      TypeError
    );
    const ledger = createSqliteReceiptLedger({ fixtureId, query });
    const unavailable = { status: "unavailable" } as const;
    expect(
      await ledger.read({ ...binding, operationId: "invalid id" })
    ).toEqual(unavailable);
    expect(await ledger.read(binding, { signal: AbortSignal.abort() })).toEqual(
      unavailable
    );
    expect(reads).toBe(0);
    expect(await ledger.read(binding)).toEqual(unavailable);
    expect(reads).toBe(1);
  });
});
