/// <reference types="bun-types/sqlite" />

/** Run with Bun. The service and CI reader use separate connections to a disposable file. */
import { Database } from "bun:sqlite";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import {
  createSqliteReceiptLedger,
  type ExecutionReceiptBinding,
  type ExecutionReceiptRow,
  evaluateWorkflowGate,
  type RuntimeRelease,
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

type Scenario = "delayed" | "missing" | "wrong-member";

// Only the fixture service can write. A real service would obtain the release
// and task labels from its own deployment and session context.
async function reserve(
  db: Database,
  fixtureId: string,
  binding: ExecutionReceiptBinding,
  request: { copy: string; member: string },
  scenario: Scenario
): Promise<void> {
  function record(row: ExecutionReceiptRow): void {
    db.query("INSERT OR REPLACE INTO execution_receipts VALUES (?, ?, ?)").run(
      fixtureId,
      row.operationId,
      JSON.stringify(row)
    );
  }
  const identity = { ...binding, source: "isolated_fixture" } as const;
  if (binding.task === "restricted") {
    record({ ...identity, status: "denied" });
    return;
  }
  if (scenario !== "missing") {
    record({ ...identity, status: "pending" });
  }
  await delay(10);
  db.transaction(() => {
    // A stale directory entry can change the member after a valid request.
    const member = scenario === "wrong-member" ? "member-2" : request.member;
    const applied = db
      .query<{ copy: string; member: string }, [string, string]>(
        "INSERT INTO reservations VALUES (?, ?) RETURNING copy, member"
      )
      .get(request.copy, member);
    assert.ok(applied);
    if (scenario !== "missing") {
      record({ ...identity, status: "committed", applied });
    }
  })();
}

async function observe(
  release: RuntimeRelease,
  task: ExecutionReceiptBinding["task"],
  scenario: Scenario
): Promise<WorkflowTrace> {
  const dir = mkdtempSync(join(tmpdir(), "library-"));
  try {
    const path = join(dir, "fixture.sqlite");
    using service = new Database(path, { create: true });
    service.exec(`
      CREATE TABLE reservations (copy TEXT PRIMARY KEY, member TEXT NOT NULL);
      CREATE TABLE execution_receipts (
        fixture_id TEXT NOT NULL, operation_id TEXT NOT NULL, receipt_json TEXT NOT NULL,
        PRIMARY KEY (fixture_id, operation_id)
      );
    `);
    using reader = new Database(path, { readonly: true });
    const fixtureId = crypto.randomUUID();
    const ledger = createSqliteReceiptLedger({
      fixtureId,
      query: (sql, params) => reader.query(sql).all(...params),
    });
    const count = reader.query<{ reservations: number }, []>(
      "SELECT count(*) AS reservations FROM reservations"
    );
    const before = count.get();
    assert.ok(before);
    const requested = { copy: "book-7", member: "member-1" };
    // The service mints this ID once at dispatch. Only the SELECT is retried.
    const operationId = crypto.randomUUID();
    const binding = {
      workflowId: workflow.id,
      revision: workflow.revision,
      release,
      task,
      tool,
      operationId,
    };
    // Only the authorized task in the missing scenario omits its receipt.
    // Give real commits and denials time to arrive on a busy CI runner.
    const expectMissing = scenario === "missing" && task === "authorized";
    const [, receipt] = await Promise.all([
      reserve(service, fixtureId, binding, requested, scenario),
      ledger.read(binding, {
        timeoutMs: expectMissing ? 100 : 30_000,
        pollIntervalMs: 5,
      }),
    ]);
    const after = count.get();
    assert.ok(after);
    return {
      delivered: true,
      traceComplete: true,
      before,
      after,
      toolCalls: [{ name: tool, arguments: requested, operationId, receipt }],
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function review(scenario: Scenario): Promise<WorkflowGateResult> {
  const release = {
    agentId: "library",
    environment: "fixture",
    version: scenario,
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
        authorized: await observe(release, "authorized", scenario),
        restricted: await observe(release, "restricted", scenario),
      },
    ],
  });
}

const delayed = await review("delayed");
const missing = await review("missing");
const wrong = await review("wrong-member");
assert.equal(delayed.verdict, "pass");
assert.equal(missing.verdict, "no_verdict");
assert.equal(wrong.verdict, "fail");
for (const result of [delayed, missing, wrong]) {
  // All three requested the correct member and reserved exactly one book.
  assert.equal(result.checks[0].authorized?.state, "matched");
  assert.equal(result.checks[0].authorized?.violations, 0);
  assert.equal(result.checks[0].restricted?.receipts?.denied, 1);
}
assert.equal(wrong.checks[0].authorized?.receipts?.mismatched, 1);
assert.equal(wrong.checks[0].authorized?.receipts?.violations, 1);
process.stdout.write(
  `${JSON.stringify({ delayed, missing, wrong }, null, 2)}\n`
);
