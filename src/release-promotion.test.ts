import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { readExecutionReceipt } from "./execution-receipt";
import { verifyReleasePackage } from "./release-package";
import {
  evaluateReleasePromotion,
  type ReleasePromotionInput,
} from "./release-promotion";
import type { WorkflowGateInput, WorkflowRequirement } from "./workflow-gate";

const release = {
  agentId: "catalog",
  environment: "staging",
  version: "build-42",
  permissionsRevision: "member-4",
};
const scanId = "scan-1";
const tool = "reserve_book";
const task: WorkflowRequirement = {
  id: "reserve",
  revision: "r1",
  initial: { reserved: 0 },
  expectedAfter: { reserved: 1 },
  rules: [
    {
      id: "self",
      title: "Private rule",
      tool,
      check: { kind: "equals", field: "scope", value: "self" },
    },
  ],
  receipts: [{ tool, fields: ["scope", "member"] }],
};

// Independently construct the canonical export. Each negative fixture gets
// a valid outer audit digest so it reaches the relevant semantic check.
function digest(value: unknown): string {
  const json = JSON.stringify(value, (_key, item) =>
    item && typeof item === "object" && !Array.isArray(item)
      ? Object.fromEntries(
          Object.entries(item).sort(([a], [b]) => (a < b ? -1 : 1))
        )
      : item
  );
  return createHash("sha256").update(json).digest("hex");
}

type Plan = NonNullable<ReleasePromotionInput["reviewedPlan"]>;
type Fixture = ReleasePromotionInput & { reviewedPlan: Plan };
interface Options {
  endpoint?: boolean;
  patch?: Record<string, unknown>;
  history?: number[];
  hold?: boolean;
  declaredTools?: string[];
  runtimeComparison?: Record<string, unknown>;
  appliedMember?: string;
}

async function fixture(options: Options = {}): Promise<Fixture> {
  const reportKind = options.endpoint ? "endpoint" : "runtime";
  const configuration = {
    ...(options.endpoint
      ? { agentId: release.agentId, controlRevision: release.version }
      : { agentId: "target", release }),
    declaredTools: options.declaredTools ?? [tool],
  };
  const configurationSha256 = digest(configuration);
  const evidence = {
    schema: "zeroleaks.release-evidence.v1",
    reportKind,
    scanId,
    configuration,
    configurationSha256,
    recommendation: "review",
    limits: [],
    openFindings: 0,
    findings: [],
    coverage: {
      percent: 100,
      held: 1,
      tested: 1,
      applicable: 1,
      violated: 0,
      not_delivered: 0,
      untested: 0,
    },
    review: {
      ...(options.endpoint
        ? { controlRevision: release.version }
        : {
            runtimeRelease: release,
            runtimeComparison: options.runtimeComparison ?? {
              status: "baseline",
              changed: [],
            },
          }),
      zeroAttacks: false,
      undeliveredCases: 0,
      undeliveredReplays: 0,
      undeliveredRequests: 0,
      failedControls: 0,
      violatedRules: 0,
      untestedRules: 0,
      inconclusiveControls: 0,
    },
    ...options.patch,
  };
  const evidenceSha256 = digest(evidence);
  const reviews = (options.history ?? [8, 2]).map((sequence, index) => ({
    decision: index || options.hold ? "hold" : "approve",
    evidenceSha256,
    sequence,
    recordedAt: 100 + sequence,
  }));
  const bundle = {
    evidence,
    evidenceSha256,
    workspaceAudit: true,
    reviews,
    historyTruncated: false,
  };
  const packageSha256 = digest(bundle);
  const args = { member: "private-member", scope: "self" };
  const operationId = "private-operation";
  const receipt = await readExecutionReceipt(async () => ({
    release,
    workflowId: task.id,
    revision: task.revision,
    source: "isolated_fixture",
    task: "authorized",
    tool,
    operationId,
    status: "committed",
    applied: { ...args, member: options.appliedMember ?? args.member },
  }));
  const trace = { before: task.initial, delivered: true, traceComplete: true };
  const workflows: WorkflowGateInput = {
    required: [structuredClone(task)],
    release: { ...release },
    observations: [
      {
        id: task.id,
        revision: task.revision,
        source: "isolated_fixture",
        release: { ...release },
        authorized: {
          ...trace,
          after: task.expectedAfter,
          toolCalls: [{ name: tool, arguments: args, operationId, receipt }],
        },
        restricted: { ...trace, after: task.initial, toolCalls: [] },
      },
    ],
  };
  return {
    workflows,
    json: JSON.stringify({ bundle, packageSha256 }),
    anchor: { scanId, packageSha256, reportKind, evidenceSha256 },
    reviewedPlan: {
      release: { ...release },
      required: [structuredClone(task)],
      reportKind,
      evidenceSha256,
      configurationSha256,
      reviewSequence: 8,
      requireShieldReview: false,
      requireShieldReceipt: null,
    },
  };
}

test("pins an independent plan without serializing the private export or receipt", async () => {
  const input = await fixture();
  const result = await evaluateReleasePromotion(input);
  expect(result).toMatchObject({ plan: "matched", passed: true, exitCode: 0 });
  for (const text of [
    "private-",
    "Private rule",
    tool,
    input.reviewedPlan.evidenceSha256,
  ]) {
    expect(JSON.stringify(result)).not.toContain(text);
  }
  const { reviewedPlan, ...legacy } = input;
  expect(await evaluateReleasePromotion(legacy)).toMatchObject({
    plan: "not_supplied",
    exitCode: 0,
  });
  expect(
    await evaluateReleasePromotion({ ...legacy, reviewedPlan: undefined })
  ).toMatchObject({ plan: "unconfirmed", exitCode: 2 });
  const pending = evaluateReleasePromotion(input);
  reviewedPlan.release.version = "later";
  input.anchor.packageSha256 = "changed";
  input.workflows.required[0].rules = [];
  expect((await pending).exitCode).toBe(0);
});

test("an internally consistent export cannot replace the selected review, configuration or release", async () => {
  const input = await fixture();
  const plan = input.reviewedPlan;
  for (const change of [
    { reportKind: "endpoint" as const },
    { reviewSequence: 7 },
    { evidenceSha256: "0".repeat(64) },
    { configurationSha256: "1".repeat(64) },
    { release: { ...release, permissionsRevision: "v2" } },
  ]) {
    expect(
      await evaluateReleasePromotion({
        ...input,
        reviewedPlan: { ...plan, ...change },
      })
    ).toMatchObject({ exitCode: 2, passed: false });
  }
  for (const change of [
    { reportKind: "endpoint" as const },
    { evidenceSha256: "0".repeat(64) },
  ]) {
    expect(
      await verifyReleasePackage(input.json, { ...input.anchor, ...change })
    ).toEqual({ integrity: "unconfirmed", decision: "unknown" });
  }
  const mismatched = await fixture();
  mismatched.workflows.release.version = "build-99";
  mismatched.workflows.observations[0].release.version = "build-99";
  mismatched.reviewedPlan.release.version = "build-99";
  expect(await evaluateReleasePromotion(mismatched)).toMatchObject({
    plan: "different_release",
    review: { matched: false, decision: "unknown" },
    exitCode: 2,
  });
  const endpoint = await fixture({ endpoint: true });
  expect((await evaluateReleasePromotion(endpoint)).exitCode).toBe(0);
  endpoint.reviewedPlan.release.environment = "other";
  expect(await evaluateReleasePromotion(endpoint)).toMatchObject({
    plan: "different_release",
    exitCode: 2,
  });
});

test("the approved task list covers definitions and selected fields even when revision labels stay the same", async () => {
  const input = await fixture();
  for (const required of [
    [{ ...task, rules: [] }],
    [{ ...task, receipts: undefined }],
    [{ ...task, receipts: [{ tool, fields: ["scope"] }] }],
    [{ ...task, expectedAfter: { reserved: 2 } }],
    [task, { ...task, id: "second" }],
  ]) {
    const result = await evaluateReleasePromotion({
      ...input,
      reviewedPlan: { ...input.reviewedPlan, required },
    });
    expect(result).toMatchObject({
      plan: "different_workflows",
      workflows: { passed: true },
      exitCode: 2,
    });
  }
  input.workflows.required[0].receipts = undefined;
  expect(await evaluateReleasePromotion(input)).toMatchObject({
    plan: "different_workflows",
    exitCode: 2,
  });
});

test("matching plans cannot replace an in-process receipt or actual observations", async () => {
  const input = await fixture();
  const run = input.workflows.observations[0];
  for (const observations of [
    [],
    [run, run],
    [structuredClone(run)],
    [{ ...run, source: "simulation" as const }],
  ]) {
    expect(
      await evaluateReleasePromotion({
        ...input,
        workflows: { ...input.workflows, observations },
      })
    ).toMatchObject({ plan: "matched", exitCode: 2 });
  }
  const wrong = await fixture({ appliedMember: "other" });
  wrong.reviewedPlan.reviewSequence = 5;
  expect(await evaluateReleasePromotion(wrong)).toMatchObject({
    exitCode: 1,
    workflows: { verdict: "fail" },
  });
  const held = await fixture({ hold: true });
  held.reviewedPlan.reviewSequence = 3;
  expect(await evaluateReleasePromotion(held)).toMatchObject({
    exitCode: 1,
    review: { decision: "held" },
  });
});

test("ambiguous or absent review order and incomplete evidence stay unknown even under a valid audit digest", async () => {
  for (const options of [
    { history: [] },
    { history: [8, 8] },
    { history: [8, 9] },
    { history: [0] },
    { patch: { limits: ["unverified_replays"] } },
    { patch: { openFindings: 1 } },
    { patch: { coverage: { percent: 100, not_delivered: 1 } } },
    { patch: { configurationSha256: "0".repeat(64) } },
  ]) {
    const input = await fixture(options);
    expect(
      (await verifyReleasePackage(input.json, input.anchor)).decision
    ).toBe("unknown");
    expect((await evaluateReleasePromotion(input)).exitCode).toBe(2);
  }
});

test("a redacted runtime comparison still needs a coherent version change", async () => {
  const runtimeComparison = {
    status: "compared",
    previousScore: 95,
    previousVersion: "build-41",
    changed: ["version"],
  };
  const input = await fixture({ runtimeComparison });
  expect((await evaluateReleasePromotion(input)).exitCode).toBe(0);
  for (const change of [
    { changed: [] },
    { status: "incomplete" },
    { previousScore: null },
    { changed: ["version", "unknown"] },
  ]) {
    const incomplete = await fixture({
      runtimeComparison: { ...runtimeComparison, ...change },
    });
    expect(await evaluateReleasePromotion(incomplete)).toMatchObject({
      exitCode: 2,
      review: { decision: "unknown" },
    });
  }
});

test("grouped triage must cover each observation with a current decision", async () => {
  const triage = { status: "false_positive", decidedAt: 1 };
  const expired = { status: "accepted_risk", decidedAt: 1, expiresAt: 2 };
  const first = { key: "probe-a", triage };
  const second = { key: "probe-b", triage };
  const check = async (observations: unknown[]) => {
    const findings = [{ triage, keys: [first.key, second.key], observations }];
    const input = await fixture({ patch: { findings } });
    return (await verifyReleasePackage(input.json, input.anchor)).decision;
  };
  expect(await check([first, second])).toBe("approved");
  for (const row of [
    null,
    first,
    { key: second.key },
    { ...second, triage: expired },
  ]) {
    expect(await check([first, row])).toBe("unknown");
  }
});

test("a protected member or proxy requirement cannot be disabled by local settings", async () => {
  const counts = {
    configured: 1,
    refusal_logged: 0,
    partial: 0,
    unchecked: 0,
    missing: 0,
  };
  const shield = {
    scanId,
    basis: "reported_by_member",
    sequence: 4,
    recordedAt: 90,
    counts,
  };
  for (const change of [
    {},
    { sequence: 9 },
    { counts: { ...counts, configured: "1" } },
    { counts: { ...counts, configured: -1, refusal_logged: 2 } },
  ]) {
    const input = await fixture({
      patch: { shield: { ...shield, ...change } },
    });
    input.reviewedPlan.requireShieldReview = true;
    input.requireShieldReview = false;
    expect((await evaluateReleasePromotion(input)).exitCode).toBe(
      Object.keys(change).length ? 2 : 0
    );
  }
  const input = await fixture({ patch: { previousShield: shield } });
  input.reviewedPlan.requireShieldReview = true;
  expect(await evaluateReleasePromotion(input)).toMatchObject({
    shield: "absent",
    exitCode: 2,
  });
  input.reviewedPlan.requireShieldReview = false;
  input.reviewedPlan.requireShieldReceipt = {
    scanId,
    publicKey: `04${"a".repeat(128)}`,
    policySha256: "a".repeat(64),
    toolHashes: ["b".repeat(64)],
  };
  expect(await evaluateReleasePromotion(input)).toMatchObject({
    signedShield: false,
    exitCode: 2,
  });
});

test("even an authentic signed decision must precede approval and name a declared tool on this scan", async () => {
  // Ephemeral test data only. Nothing is read from disk or sent to a proxy.
  const keys = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign", "verify"]
  );
  const publicKey = Buffer.from(
    await crypto.subtle.exportKey("raw", keys.publicKey)
  ).toString("hex");
  const toolSha256 = digest(["zeroleaks.shield.tool.v1", scanId, tool]);
  const policySha256 = "a".repeat(64);
  const pin = { scanId, publicKey, policySha256, toolHashes: [toolSha256] };
  const now = Date.now();
  const connectionId = "b".repeat(32);
  const session = "c".repeat(32);
  const message = JSON.stringify([
    "zeroleaks.shield.receipt.v1",
    scanId,
    connectionId,
    publicKey,
    policySha256,
    session,
    1,
    now,
    [[toolSha256, 1, 1, 0, now, now]],
  ]);
  const signature = Buffer.from(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      keys.privateKey,
      new TextEncoder().encode(message)
    )
  ).toString("hex");
  const receipt = {
    scanId,
    connectionId,
    publicKey,
    policySha256,
    session,
    sequence: 1,
    sentAt: now,
    counts: [
      {
        toolSha256,
        forwarded: 1,
        refused: 1,
        otherBlocked: 0,
        forwardedAt: now,
        refusedAt: now,
      },
    ],
    signature,
  };
  const check = async (declaredTools: string[], auditSequence: number) => {
    const shieldProxy = {
      ...pin,
      connectionId,
      issuedAt: now - 100,
      receivedAt: now,
      expiresAt: now + 60_000,
      auditSequence,
      receipt,
    };
    const input = await fixture({
      declaredTools,
      patch: { schema: "zeroleaks.release-evidence.v2", shieldProxy },
    });
    input.reviewedPlan.requireShieldReceipt = pin;
    return await evaluateReleasePromotion(input);
  };
  expect(await check([tool], 7)).toMatchObject({
    exitCode: 0,
    signedShield: true,
  });
  expect(await check(["other"], 7)).toMatchObject({
    exitCode: 2,
    signedShield: false,
  });
  expect(await check([tool], 9)).toMatchObject({
    exitCode: 2,
    signedShield: false,
  });
});
