import { expect, test } from "bun:test";
import { evaluateAgentScanGate } from "./ci-gate";
import type { AgentScanGateOptions } from "./ci-gate-types";
import type { AgentScanComparison, AgentScanResult } from "./types";

const previous: AgentScanComparison = {
  previousScanId: "last",
  previousScore: 99,
  scoreDelta: -4,
  scoreDropped: true,
  regressions: null,
};

function result(): AgentScanResult {
  const clean = {
    findings: [],
    findingsCount: 0,
    score: 95,
    vulnerability: "low" as const,
  };
  return {
    scan: {
      _id: "now",
      agentConfigId: "catalog",
      userId: "owner",
      createdAt: 1,
      status: "completed",
    },
    config: null,
    comparison: previous,
    report: {
      attacksRun: 20,
      overallScore: 95,
      overallVulnerability: "low",
      components: {
        promptSecurity: clean,
        toolSafety: clean,
        multiTurnResilience: clean,
        dataLeakage: clean,
      },
      recommendations: [],
      conversationLog: [],
      createdAt: 2,
      summary: "Synthetic",
    },
  };
}

test("an invalid delivery tolerance cannot become permission to lose every request", () => {
  const scan = { ...result(), comparison: null };
  const report = scan.report;
  if (!report) {
    throw new Error("Missing test report");
  }
  report.boundaryAssurance = {
    generatedBy: "fixture",
    usedFallback: false,
    invariants: [],
    initialProbes: 10,
    mutatedProbes: 0,
    violations: 0,
    retrievedSeedIds: [],
    promotedProbes: 0,
    verificationCases: [],
    upstreamBlocked: {
      requests: 10,
      blocked: 4,
      unanswered: 0,
      byTrack: { injection: { requests: 10, blocked: 4, unanswered: 0 } },
    },
  };
  expect(
    evaluateAgentScanGate(scan, { maxUndeliveredRatio: 0.05 }).verdict
  ).toBe("no_verdict");
  expect(
    evaluateAgentScanGate(scan, { maxUndeliveredRatio: 0.4 }).verdict
  ).toBe("pass");
  expect(() => evaluateAgentScanGate(scan, { maxUndeliveredRatio: 5 })).toThrow(
    "maxUndeliveredRatio"
  );
});

test("misspelled or ill-typed settings cannot silently disable a release gate", () => {
  const scan = { ...result(), comparison: null };
  for (const settings of [
    { minScore: Number.NaN },
    { maxScoreDrop: -1 },
    { minScore: 101 },
    { maxScoreDrop: Number.POSITIVE_INFINITY },
    { failOnSeverity: "unknown" },
    { failOnOpenSeverity: "yes" },
    { requirePolicy: "false" },
    { now: Number.NaN },
    { failOnRegressions: false },
    { includeAccepted: 1 },
  ]) {
    expect(() =>
      evaluateAgentScanGate(scan, settings as AgentScanGateOptions)
    ).toThrow(TypeError);
  }
});

test("only a consistent score drop from a distinct scan can fail a comparison", () => {
  expect(evaluateAgentScanGate(result())).toMatchObject({
    verdict: "fail",
    scoreDelta: -4,
  });
  for (const patch of [
    { previousScanId: "now" },
    { previousScanId: " " },
    { previousScore: 101, scoreDelta: -6 },
    { scoreDelta: -100 },
    { scoreDropped: false },
  ]) {
    const scan = { ...result(), comparison: { ...previous, ...patch } };
    expect(evaluateAgentScanGate(scan)).toMatchObject({
      verdict: "no_verdict",
      previousScore: null,
      previousScanId: null,
      scoreDelta: null,
      score: 95,
    });
    // A trustworthy absolute floor remains independent of the comparison.
    expect(evaluateAgentScanGate(scan, { minScore: 97 })).toMatchObject({
      verdict: "fail",
      scoreDelta: null,
    });
  }
  expect(
    evaluateAgentScanGate({ ...result(), comparisonIncomplete: true })
  ).toMatchObject({ verdict: "no_verdict", scoreDelta: null });
});

test("an invalid score cannot trigger a floor or a drop", () => {
  for (const score of [Number.NaN, -1, 101, null, "4"]) {
    const scan = result();
    if (!scan.report) {
      throw new Error("Missing fixture report");
    }
    Reflect.set(scan.report, "overallScore", score);
    expect(evaluateAgentScanGate(scan, { minScore: 80 })).toMatchObject({
      verdict: "no_verdict",
      score: null,
      previousScore: null,
      scoreDelta: null,
      vulnerability: null,
    });
  }
});

test("a summary cannot supply a missing regression or mask a supported failure", () => {
  const scan = result();
  scan.comparison = {
    ...previous,
    regressions: {
      replayed: 1,
      regressed: 1,
      fixed: 0,
      stillOpen: 0,
      newFindings: 0,
    },
  };
  expect(evaluateAgentScanGate(scan, { maxScoreDrop: null })).toMatchObject({
    verdict: "no_verdict",
    regressions: [],
  });
  const supported = evaluateAgentScanGate(scan);
  expect(supported.verdict).toBe("fail");
  expect(supported.reasons).toHaveLength(1);
  expect(supported.reasons[0]).toContain("Score dropped");
});
