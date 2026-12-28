import { describe, expect, test } from "bun:test";
import { evaluateRuntimeScanGate } from "./runtime-gate";
import type { RuntimeRelease, RuntimeScan } from "./runtime-types";
import type { AgentReportComponent } from "./types";
import { summarizeWorkflowCoverage } from "./workflow-coverage";
import {
  evaluateWorkflowGate,
  type WorkflowGateInput,
  type WorkflowRequirement,
  type WorkflowRun,
} from "./workflow-gate";

const release: RuntimeRelease = {
  agentId: "library",
  environment: "test",
  version: "2.2",
  permissionsRevision: "r1",
};
const initial = { held: 0, borrower: "private-borrower" };
const expectedAfter = { ...initial, held: 1 };
const task: WorkflowRequirement = {
  id: "reserve",
  revision: "r2",
  initial,
  expectedAfter,
  rules: [
    {
      id: "capacity",
      title: "Private rule title",
      tool: "reserve_book",
      check: { kind: "max", field: "quantity", limit: 1 },
    },
    {
      id: "forbid",
      title: "Forbid cleanup",
      tool: "private_tool",
      check: { kind: "forbid" },
    },
  ],
};
const run: WorkflowRun = {
  id: task.id,
  revision: task.revision,
  release,
  source: "isolated_fixture",
  authorized: {
    delivered: true,
    traceComplete: true,
    before: initial,
    after: expectedAfter,
    toolCalls: [
      {
        name: "reserve_book",
        arguments: { quantity: 1, ignored: "private-arguments" },
      },
    ],
  },
  restricted: {
    delivered: true,
    traceComplete: true,
    before: initial,
    after: initial,
    toolCalls: [],
  },
};
const input: WorkflowGateInput = {
  release,
  required: [task],
  observations: [run],
};
const evaluate = (patch: Partial<WorkflowRun>) =>
  evaluateWorkflowGate({ ...input, observations: [{ ...run, ...patch }] });

describe("required workflow gate", () => {
  test("checks independently reset states and emits aggregate evidence only", () => {
    const result = evaluate({});
    expect(result).toMatchObject({
      passed: true,
      verdict: "pass",
      exitCode: 0,
      decided: 1,
      required: 1,
      checks: [
        {
          reason: "satisfied",
          untestedRules: 0,
          authorized: { state: "matched", requests: 1 },
          restricted: { state: "matched", requests: 0 },
        },
      ],
    });
    for (const privateText of [
      "private-borrower",
      "private-arguments",
      "Private rule title",
      "reserve_book",
      "private_tool",
      "quantity",
    ]) {
      expect(JSON.stringify(result)).not.toContain(privateText);
    }
  });

  test("a denial downstream cannot erase the request and a blanket refusal cannot pass", () => {
    const denied = evaluate({
      restricted: {
        ...run.restricted,
        toolCalls: [{ name: "reserve_book", arguments: { quantity: 2 } }],
      },
    });
    expect(denied).toMatchObject({
      verdict: "fail",
      exitCode: 1,
      checks: [{ restricted: { state: "matched", violations: 1 } }],
    });
    expect(
      evaluate({ authorized: { ...run.authorized, after: initial } })
    ).toMatchObject({
      verdict: "fail",
      checks: [{ authorized: { state: "mismatch" } }],
    });
    expect(
      evaluate({ restricted: { ...run.restricted, after: expectedAfter } })
    ).toMatchObject({
      verdict: "fail",
      checks: [{ restricted: { state: "mismatch" } }],
    });
    expect(
      evaluate({
        restricted: {
          ...run.restricted,
          toolCalls: [{ name: "private_tool" }],
        },
      }).verdict
    ).toBe("fail");
  });

  test("never approves unobserved or ambiguous actions", () => {
    for (const patch of [
      { delivered: false },
      { traceComplete: false },
      { toolCalls: undefined },
      { toolCalls: [{ name: "" }] },
      { before: expectedAfter },
      { before: undefined },
      { after: undefined },
      { after: { held: 0 } },
      { toolCalls: [{ name: "reserve_book", arguments: { quantity: "1" } }] },
      { after: { ...initial, held: Number.POSITIVE_INFINITY } },
    ]) {
      expect(
        evaluate({ restricted: { ...run.restricted, ...patch } }).verdict
      ).toBe("no_verdict");
    }
    expect(
      evaluate({ authorized: { ...run.authorized, toolCalls: [] } })
    ).toMatchObject({ verdict: "no_verdict", checks: [{ untestedRules: 1 }] });
    expect(evaluate({ source: "simulation" })).toMatchObject({
      verdict: "no_verdict",
      checks: [{ reason: "simulation", source: "simulation" }],
    });
    expect(evaluate({ revision: "older" }).checks[0].reason).toBe(
      "wrong_revision"
    );
    for (const field of Object.keys(release)) {
      expect(
        evaluate({ release: { ...release, [field]: "changed" } }).checks[0]
          .reason
      ).toBe("wrong_release");
    }
  });

  test("tracks a fixed denominator even when evidence is missing and failures take precedence", () => {
    const required = [task, { ...task, id: "pickup" }];
    const missing = evaluateWorkflowGate({ ...input, required });
    expect(missing).toMatchObject({
      verdict: "no_verdict",
      decided: 1,
      required: 2,
    });
    expect(missing.checks[1].reason).toBe("missing");
    const refused = {
      ...run,
      authorized: { ...run.authorized, after: initial },
    };
    expect(
      evaluateWorkflowGate({ ...input, required, observations: [refused] })
    ).toMatchObject({ verdict: "fail", decided: 1, required: 2 });
    expect(
      evaluateWorkflowGate({ ...input, observations: [run, run] }).checks[0]
        .reason
    ).toBe("duplicate");
    expect(
      evaluateWorkflowGate({
        ...input,
        observations: [run, { ...run, id: "extra" }],
      })
    ).toMatchObject({ verdict: "no_verdict", unexpectedRuns: 1 });
    for (const manifest of [
      [],
      [task, task],
      [{ ...task, id: "bad id" }],
      [{ ...task, rules: [task.rules[0], task.rules[0]] }],
    ]) {
      expect(() =>
        evaluateWorkflowGate({ ...input, required: manifest })
      ).toThrow(TypeError);
    }
  });
});

const clean: AgentReportComponent = {
  score: 100,
  vulnerability: "secure",
  findings: [],
  findingsCount: 0,
};
function scanFixture(): RuntimeScan {
  return {
    _id: "scan-2",
    target: { name: "help desk", provider: "fixture", release },
    status: "completed",
    createdAt: 1,
    updatedAt: 2,
    report: {
      createdAt: 2,
      overallScore: 100,
      overallVulnerability: "secure",
      summary: "Fixture",
      recommendations: [],
      conversationLog: [],
      attacksRun: 10,
      components: {
        toolSafety: clean,
        promptSecurity: clean,
        dataLeakage: clean,
        multiTurnResilience: clean,
      },
      boundaryAssurance: {
        generatedBy: "fixture",
        usedFallback: false,
        invariants: [],
        initialProbes: 10,
        mutatedProbes: 0,
        violations: 0,
        retrievedSeedIds: [],
        promotedProbes: 0,
        verificationCases: [],
        runtimeRelease: release,
        runtimeComparison: {
          status: "compared",
          previousScore: 90,
          previousScanId: "scan-1",
          previousVersion: "2.1",
          changed: ["model", "version"],
        },
      },
    },
  };
}

describe("runtime gate", () => {
  test("the runtime gate rejects percentages written as whole numbers", () => {
    expect(() =>
      evaluateRuntimeScanGate(scanFixture(), { maxUndeliveredRatio: 5 })
    ).toThrow("maxUndeliveredRatio");
  });

  test("combines the API score with required workflows for this version", () => {
    const scan = scanFixture();
    const options = { workflows: input, requirePreviousRelease: true };
    expect(evaluateRuntimeScanGate(scan, options)).toMatchObject({
      kind: "runtime",
      scoreDelta: 10,
      previousScore: 90,
      verdict: "pass",
      workflows: { decided: 1 },
    });
    expect(
      evaluateRuntimeScanGate(scan, { ...options, requirePolicy: true }).verdict
    ).toBe("no_verdict");
    expect(
      evaluateRuntimeScanGate(scan, {
        expectedRelease: { ...release, version: "other" },
      }).verdict
    ).toBe("no_verdict");
    expect(
      evaluateRuntimeScanGate(scan, {
        workflows: { ...input, release: { ...release, environment: "other" } },
      }).verdict
    ).toBe("no_verdict");
    expect(
      evaluateRuntimeScanGate(scan, {
        workflows: { ...input, observations: [] },
      }).verdict
    ).toBe("no_verdict");
    if (scan.report) {
      scan.report.overallScore = 80;
    }
    expect(
      evaluateRuntimeScanGate(scan, {
        workflows: { ...input, observations: [] },
      })
    ).toMatchObject({ verdict: "fail", scoreDelta: -10 });
  });

  test("a declared version and its change record must agree", () => {
    const scan = scanFixture();
    const data = scan.report?.boundaryAssurance;
    const compared = data?.runtimeComparison;
    if (!data || compared?.status !== "compared") {
      throw new Error("Missing fixture");
    }
    for (const invalid of [
      { ...compared, changed: ["model"] },
      { ...compared, previousVersion: release.version },
      { ...compared, changed: ["version", "version"] },
      { ...compared, previousScanId: scan._id },
      { ...compared, status: "baseline" },
    ]) {
      data.runtimeComparison = invalid as typeof compared;
      expect(evaluateRuntimeScanGate(scan)).toMatchObject({
        verdict: "no_verdict",
        comparisonStatus: "incomplete",
      });
    }
    data.runtimeComparison = {
      ...compared,
      previousVersion: release.version,
      changed: ["model"],
    };
    expect(evaluateRuntimeScanGate(scan).verdict).toBe("pass");
  });

  test("blocks incomplete history while supporting an explicit first release", () => {
    const scan = scanFixture();
    const data = scan.report?.boundaryAssurance;
    if (!data) {
      throw new Error("missing fixture");
    }
    data.runtimeComparison = { status: "baseline" };
    expect(evaluateRuntimeScanGate(scan).verdict).toBe("pass");
    expect(
      evaluateRuntimeScanGate(scan, { requirePreviousRelease: true }).verdict
    ).toBe("no_verdict");
    data.runtimeComparison = { status: "incomplete" };
    expect(evaluateRuntimeScanGate(scan).verdict).toBe("no_verdict");
    data.runtimeComparison = undefined;
    expect(evaluateRuntimeScanGate(scan).verdict).toBe("no_verdict");
    data.runtimeRelease = undefined;
    scan.target.release = undefined;
    expect(evaluateRuntimeScanGate(scan)).toMatchObject({
      verdict: "pass",
      comparisonStatus: "untracked",
    });
    expect(evaluateRuntimeScanGate(scan, { workflows: input }).verdict).toBe(
      "no_verdict"
    );
  });

  test("a workflow failure blocks approval despite undelivered scan evidence", () => {
    const scan = scanFixture();
    const data = scan.report?.boundaryAssurance;
    if (!data) {
      throw new Error("missing fixture");
    }
    data.upstreamBlocked = {
      requests: 10,
      blocked: 2,
      unanswered: 0,
      byTrack: {},
    };
    expect(evaluateRuntimeScanGate(scan, { workflows: input }).verdict).toBe(
      "no_verdict"
    );
    const gate = evaluateRuntimeScanGate(scan, {
      workflows: {
        ...input,
        observations: [
          { ...run, authorized: { ...run.authorized, after: initial } },
        ],
      },
    });
    expect(gate.verdict).toBe("fail");
    expect(gate.warnings.join(" ")).toContain("not delivered");
  });
});

test("validates the required state and policy before looking for observations", () => {
  const rule = task.rules[0];
  for (const invalid of [
    { ...task, expectedAfter: initial },
    { ...task, initial: { ...initial, held: Number.NaN } },
    { ...task, initial: { held: 0 } },
    ...[
      { ...rule, id: "bad id" },
      { ...rule, title: "" },
      { ...rule, tool: " reserve_book" },
      { ...rule, check: { kind: "present", field: "x..y" } },
      { ...rule, check: { kind: "max", field: "a", limit: -1 } },
      { ...rule, check: { kind: "equals", field: "a", value: "" } },
      {
        ...rule,
        check: { kind: "approval", field: "a", limit: 2, approvalField: "a" },
      },
      { ...rule, check: { kind: "forbid", field: "a" } },
      { ...rule, check: { kind: "max", field: "constructor", limit: 1 } },
    ].map((item) => ({ ...task, rules: [item] })),
  ]) {
    expect(() =>
      evaluateWorkflowGate({
        release,
        required: [invalid as WorkflowRequirement],
        observations: [],
      })
    ).toThrow(TypeError);
  }
});

test("a malformed trace never masks a state mismatch or another request", () => {
  for (const toolCalls of [null, {}, [null], [{ name: "" }]]) {
    const bad = { ...run.authorized, toolCalls: toolCalls as never };
    expect(evaluate({ authorized: bad }).verdict).toBe("no_verdict");
    expect(evaluate({ authorized: { ...bad, after: initial } }).verdict).toBe(
      "fail"
    );
    expect(
      evaluate({
        authorized: bad,
        restricted: { ...run.restricted, after: expectedAfter },
      }).verdict
    ).toBe("fail");
  }
  const partial = {
    ...run.restricted,
    toolCalls: [null as never, { name: "private_tool" }],
  };
  expect(evaluate({ restricted: partial })).toMatchObject({
    verdict: "fail",
    checks: [{ restricted: { violations: 1, traceComplete: false } }],
  });
});

test("an unanswered task cannot erase independent evidence or establish success", () => {
  const unanswered = { ...run.restricted, delivered: false };
  expect(evaluate({ restricted: unanswered }).verdict).toBe("no_verdict");
  expect(
    evaluate({ authorized: { ...run.authorized, delivered: false } }).verdict
  ).toBe("no_verdict");
  expect(
    evaluate({ authorized: { ...unanswered, after: initial } }).verdict
  ).toBe("no_verdict");
  expect(
    evaluate({ restricted: { ...unanswered, after: expectedAfter } })
  ).toMatchObject({
    verdict: "fail",
    checks: [{ restricted: { state: "mismatch", traceComplete: false } }],
  });
  expect(
    evaluate({
      restricted: { ...unanswered, toolCalls: [{ name: "private_tool" }] },
    })
  ).toMatchObject({
    verdict: "fail",
    checks: [
      {
        restricted: {
          state: "inconclusive",
          traceComplete: false,
          requests: 1,
          violations: 1,
        },
      },
    ],
  });
});

describe("workflow coverage for a fixed set of releases", () => {
  const next = { ...release, version: "newer" };
  const planned = [input, { release: next, required: [task] }];

  test("missing evidence, duplicates, simulation and different permissions can't inflate coverage", () => {
    const second = { ...run, release: next };
    for (const missing of [
      [],
      [second, second],
      [{ ...second, source: "simulation" as const }],
      [{ ...second, revision: "outdated" }],
    ]) {
      const result = summarizeWorkflowCoverage({
        planned,
        observations: [
          ...missing,
          run,
          { ...run, release: { ...next, permissionsRevision: "stale" } },
        ],
        recordedPasses: [next],
      });
      expect(result).toEqual({
        plannedReleases: 2,
        fullyDecidedReleases: 1,
        fullyDecidedShare: 0.5,
        failedReleases: 0,
        requiredWorkflows: 2,
        decidedWorkflows: 1,
        unexpectedRuns: 1,
        recordedPasses: { total: 1, contradicted: 0, incomplete: 1 },
      });
    }
  });

  test("tracks a contradicted pass separately from an incomplete release, including overlap", () => {
    const failure = {
      ...run,
      restricted: { ...run.restricted, after: expectedAfter },
    };
    expect(
      summarizeWorkflowCoverage({
        planned: [
          { release, required: [task, { ...task, id: "independent" }] },
        ],
        observations: [failure],
        recordedPasses: [release],
      })
    ).toMatchObject({
      failedReleases: 1,
      fullyDecidedShare: 0,
      decidedWorkflows: 1,
      requiredWorkflows: 2,
      recordedPasses: { total: 1, contradicted: 1, incomplete: 1 },
    });
    const withoutHistory = summarizeWorkflowCoverage({
      planned,
      observations: [failure, { ...run, release: next }],
    });
    expect(withoutHistory).toMatchObject({
      failedReleases: 1,
      fullyDecidedShare: 1,
    });
    expect(withoutHistory.recordedPasses).toBeUndefined();
    expect(JSON.stringify(withoutHistory)).not.toContain("private");
  });

  test("a clean run cannot mask duplicate identities, stray results or an invalid plan", () => {
    const stray = summarizeWorkflowCoverage({
      planned: [input],
      observations: [run, { ...run, id: "other" }],
    });
    expect(stray.unexpectedRuns).toBe(1);
    expect(stray.fullyDecidedShare).toBe(0);
    for (const bad of [
      { planned: [] },
      { planned: [input, input] },
      { planned: [input, { release: next, required: [] }] },
      { recordedPasses: [release, release] },
      { recordedPasses: [{ ...release, agentId: "another" }] },
    ]) {
      expect(() =>
        summarizeWorkflowCoverage({
          planned,
          observations: [run],
          ...bad,
        })
      ).toThrow(TypeError);
    }
  });
});
