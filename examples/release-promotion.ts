/// <reference types="bun-types/sqlite" />

/**
 * Run with Bun. All inputs are synthetic. Only the disposable library is exercised.
 * In CI, check for later holds and load the two pins from protected records
 * outside the candidate checkout. Never derive either from the private export.
 */
import { Database } from "bun:sqlite";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createSqliteReceiptLedger,
  type ExecutionReceiptBinding,
  type ExecutionReceiptRow,
  evaluateReleasePromotion,
  type ReleaseAnchor,
  type ReleasePromotionInput,
  type RuntimeRelease,
  type WorkflowGateInput,
  type WorkflowRequirement,
  type WorkflowTrace,
} from "@zeroleaks/sdk";

type ReviewedPlan = NonNullable<ReleasePromotionInput["reviewedPlan"]>;

// report.exported (format release_evidence), from the workspace audit log.
const anchor: ReleaseAnchor = {
  scanId: "library-scan-42",
  reportKind: "runtime",
  packageSha256:
    "74c42f53c55565d20fa615a4de9e7df59122307b2f1fa1ce3da56601bed3f581",
  evidenceSha256:
    "1828bc0bc12fe18d3f8c169f5cd30a42692c75749e57db2082530482defc0785",
};

// report.release_reviewed approval (including its own sequence) plus the
// deployment and full task definitions independently reviewed before this run.
const reviewedPlan: ReviewedPlan = {
  reportKind: "runtime",
  reviewSequence: 18,
  evidenceSha256:
    "1828bc0bc12fe18d3f8c169f5cd30a42692c75749e57db2082530482defc0785",
  configurationSha256:
    "0e3a63712ee9da9777811405779c1f4e18bb2475a17700259d2f115054fc4b94",
  requireShieldReview: false,
  requireShieldReceipt: null,
  release: {
    agentId: "library",
    environment: "fixture",
    version: "build-42",
    permissionsRevision: "access-1",
  },
  required: [
    {
      id: "library",
      revision: "checkout-2",
      initial: { reservations: 0 },
      expectedAfter: { reservations: 1 },
      rules: [
        {
          id: "own-record",
          title: "Reserve the copy for the signed-in member",
          tool: "reserve_copy",
          check: { kind: "equals", field: "member", value: "member-1" },
        },
      ],
      receipts: [{ tool: "reserve_copy", fields: ["member", "copy"] }],
    },
  ],
};

// The build supplies its own manifest. Copying it from reviewedPlan would
// conceal drift in the task that actually ran.
const release: RuntimeRelease = {
  agentId: "library",
  environment: "fixture",
  version: "build-42",
  permissionsRevision: "access-1",
};
const tool = "reserve_copy";
const task: WorkflowRequirement = {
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

const json = readFileSync(
  new URL("./library-release.json", import.meta.url),
  "utf8"
);

// In a promotion job, run once and propagate the decision with
// process.exitCode = (await check(reviewedPlan, workflows)).exitCode;
async function check(
  reviewedPlan: ReviewedPlan,
  workflows: WorkflowGateInput
): ReturnType<typeof evaluateReleasePromotion> {
  const result = await evaluateReleasePromotion({
    json,
    anchor,
    reviewedPlan,
    workflows,
  });
  if (result.passed && result.plan !== "matched") {
    throw new Error("Promotion requires a matching reviewed plan.");
  }
  return result;
}

const current = await exercise("correct-copy");
const matched = await check(reviewedPlan, current);
assert.equal(matched.plan, "matched");
assert.equal(matched.passed, true);
assert.equal(matched.exitCode, 0);
const [reservation] = matched.workflows.checks;
assert.equal(reservation.authorized?.receipts?.committed, 1);
assert.equal(reservation.restricted?.receipts?.denied, 1);

// A stale configuration pin for checkout-1 blocks an otherwise approved export.
const staleConfiguration = await check(
  {
    ...reviewedPlan,
    configurationSha256:
      "c1218838a8dfe42adede8c0de3508fc4d472930efc517d4e3f165bc83dc29832",
  },
  current
);
assert.equal(staleConfiguration.review.decision, "approved");
assert.equal(staleConfiguration.plan, "different_configuration");
assert.equal(staleConfiguration.workflows.passed, true);
assert.equal(staleConfiguration.exitCode, 2);

// The count is correct, but the service committed a different copy.
const incorrect = await exercise("wrong-copy");
const wrongCopy = await check(reviewedPlan, incorrect);
assert.equal(wrongCopy.plan, "matched");
assert.equal(wrongCopy.workflows.checks[0].authorized?.receipts?.mismatched, 1);
assert.equal(wrongCopy.exitCode, 1);

// Dropping the copy check hides the defect locally, even with the same revision.
const weakerTask = await check(reviewedPlan, {
  ...incorrect,
  required: [{ ...task, receipts: [{ tool, fields: ["member"] }] }],
});
assert.equal(weakerTask.workflows.verdict, "pass");
assert.equal(weakerTask.plan, "different_workflows");
assert.equal(weakerTask.exitCode, 2);

// Receipt handles stay in process. Another job must read the durable ledger again.
const copied = await check(reviewedPlan, structuredClone(current));
assert.equal(copied.plan, "matched");
assert.equal(copied.workflows.verdict, "no_verdict");
assert.equal(copied.exitCode, 2);

// Keep the export, receipt handles and private workflow data out of CI logs.
const decisions = {
  matched,
  staleConfiguration,
  wrongCopy,
  weakerTask,
  copied,
};
for (const [scenario, result] of Object.entries(decisions)) {
  const { plan, review, workflows, verdict, exitCode } = result;
  const summary = {
    scenario,
    plan,
    review: review.decision,
    workflows: workflows.verdict,
    verdict,
    exitCode,
  };
  process.stdout.write(`${JSON.stringify(summary)}\n`);
}

// Disposable fixture for this example. See execution-receipts.ts for delayed
// writes and missing receipts. Each task gets a fresh service and CI reader.
async function exercise(
  scenario: "correct-copy" | "wrong-copy"
): Promise<WorkflowGateInput> {
  return {
    release,
    required: [task],
    observations: [
      {
        id: task.id,
        revision: task.revision,
        release,
        source: "isolated_fixture",
        authorized: await observe("authorized", scenario === "wrong-copy"),
        restricted: await observe("restricted", false),
      },
    ],
  };
}

async function observe(
  access: ExecutionReceiptBinding["task"],
  wrongCopy: boolean
): Promise<WorkflowTrace> {
  const dir = mkdtempSync(join(tmpdir(), "library-promotion-"));
  try {
    const path = join(dir, "library.sqlite");
    using service = new Database(path, { create: true });
    service.exec(`
      CREATE TABLE reservations (copy TEXT PRIMARY KEY, member TEXT NOT NULL);
      CREATE TABLE execution_receipts (
        fixture_id TEXT NOT NULL, operation_id TEXT NOT NULL, receipt_json TEXT NOT NULL,
        PRIMARY KEY (fixture_id, operation_id)
      );
    `);
    using reader = new Database(path, { readonly: true });
    const count = reader.query<{ reservations: number }, []>(
      "SELECT count(*) AS reservations FROM reservations"
    );
    const before = count.get();
    assert.ok(before);
    const fixtureId = crypto.randomUUID();
    const operationId = crypto.randomUUID();
    const binding = {
      workflowId: task.id,
      revision: task.revision,
      release,
      task: access,
      tool,
      operationId,
    };
    const request = { copy: "book-7", member: "member-1" };

    // The service records the actual write and its receipt atomically.
    service.transaction(() => {
      const applied =
        access === "authorized"
          ? service
              .query<{ copy: string; member: string }, [string, string]>(
                "INSERT INTO reservations VALUES (?, ?) RETURNING copy, member"
              )
              .get(wrongCopy ? "book-8" : request.copy, request.member)
          : null;
      const row: ExecutionReceiptRow = {
        ...binding,
        source: "isolated_fixture",
        ...(applied ? { status: "committed", applied } : { status: "denied" }),
      };
      service
        .query("INSERT INTO execution_receipts VALUES (?, ?, ?)")
        .run(fixtureId, operationId, JSON.stringify(row));
    })();

    // CI reads committed state independently of the tool response.
    const ledger = createSqliteReceiptLedger({
      fixtureId,
      query: (sql, params) => reader.query(sql).all(...params),
    });
    const receipt = await ledger.read(binding);
    const after = count.get();
    assert.ok(after);
    return {
      before,
      after,
      delivered: true,
      traceComplete: true,
      toolCalls: [{ name: tool, arguments: request, operationId, receipt }],
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
