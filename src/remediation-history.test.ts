import { describe, expect, test } from "bun:test";
import { evaluateFixVerificationGate } from "./ci-gate-verify";
import { formatFixVerificationJUnit } from "./ci-junit";
import { formatFixVerificationSarif } from "./ci-sarif";
import {
  formatFixVerificationJson,
  formatFixVerificationMarkdown,
} from "./ci-summary";
import type {
  FixVerification,
  FixVerificationUtilityStatus,
} from "./fix-verification-types";
import { summarizeRemediationHistory } from "./remediation-history";
import type { AgentScanResult, RegressionStatus } from "./types";

const agentConfigId = "library";
const empty = {
  score: 100,
  vulnerability: "secure" as const,
  findings: [],
  findingsCount: 0,
};
const identity = {
  kind: "boundary",
  category: "boundary_violation",
  technique: "limit",
  severity: "high",
} as const;
const keys = ["case-1", "case-2"];

function scan(
  at: number,
  status: RegressionStatus,
  controlRevision = "guard-1",
  observed = true
): AgentScanResult {
  return {
    config: null,
    scan: {
      _id: `scan-${at}`,
      agentConfigId,
      userId: "owner",
      status: "completed",
      createdAt: at - 5,
      completedAt: at,
      controlRevision,
    },
    report: {
      attacksRun: 2,
      overallScore: 100,
      overallVulnerability: "secure",
      createdAt: at,
      summary: "fixture",
      conversationLog: [],
      recommendations: [],
      components: {
        promptSecurity: empty,
        toolSafety: empty,
        multiTurnResilience: empty,
        dataLeakage: empty,
      },
      boundaryAssurance: {
        generatedBy: "fixture",
        usedFallback: false,
        invariants: [],
        initialProbes: 2,
        mutatedProbes: 0,
        retrievedSeedIds: [],
        promotedProbes: 0,
        verificationCases: [],
        violations: 0,
        controlRevision,
        regressionReplay: {
          replayed: observed && status !== "new" ? keys.length : 0,
          fixed: status === "fixed" ? keys.length : 0,
          stillOpen: 0,
          newFindings: status === "new" ? keys.length : 0,
          regressed: status === "regressed" && observed ? keys.length : 0,
          notRetested: observed ? 0 : keys.length,
          cases: keys.map((key) => ({
            ...identity,
            key,
            turns: ["private-turn"],
            status,
            firstSeenScanId: "scan-10",
            lastViolatedScanId: "scan-10",
            heldFixedScans: status === "fixed" ? 1 : 0,
            retested: observed ? undefined : false,
            ...(observed && status !== "new" ? { retested: true } : {}),
          })),
        },
      },
    },
  };
}

function run(key: string, at: number): FixVerification {
  return {
    id: `verify-${key}-${at}`,
    agentConfigId,
    agentScanId: "scan-10",
    reportId: "report-1",
    status: "completed",
    source: "api_key",
    createdAt: at - 1,
    completedAt: at,
    includeFixed: false,
    controlRevision: "guard-2",
    requestedCaseKeys: [key],
    progress: {
      replayCompleted: 1,
      replayTotal: 1,
      twinCompleted: 0,
      twinTotal: 0,
    },
    cases: [
      {
        ...identity,
        key,
        priorStatus: "new",
        status: "fixed",
        evidence: "private-evidence",
        intent: "private-intent",
        attempts: 3,
        delivered: 3,
        landed: 0,
      },
    ],
    summary: {
      fixed: 1,
      stillLanding: 0,
      replayed: 1,
      notDelivered: 0,
      inconclusive: 0,
      notReplayed: 0,
      attemptsPerCase: 3,
      upstreamBlocked: { blocked: 0, requests: 3 },
      twins: { total: 0, notRun: 0, refused: 0, served: 0, inconclusive: 0 },
      containment: { payloadRewrites: 0, sanitizedPayloads: 0 },
    },
    utility: [],
  };
}

const history = {
  agentConfigId,
  scans: [scan(10, "new")],
  verifications: [run(keys[1], 50), run(keys[0], 30)],
};

describe("offline remediation history", () => {
  test("the median uses distinct verified cases and never counts missing follow-up as success", () => {
    const result = summarizeRemediationHistory(history);
    expect(result).toMatchObject({
      verifiedCases: 2,
      medianTimeToVerifiedFixMs: 30,
      followedOnLaterRelease: 0,
      recurrenceRate: null,
      excludedRuns: 0,
    });
    for (const row of result.cases) {
      expect(row.status).toBe("verified_pending_scan");
      expect(row.events[1].utility).toBe("not_run");
    }
    expect(JSON.stringify(result)).not.toContain("private-");
  });

  test("contradictory replay totals cannot close open or pending cases", () => {
    for (const totals of [{ replayed: 0 }, { fixed: 0 }, { replayed: 1 }]) {
      const followUp = scan(60, "fixed", "guard-3");
      const ledger = followUp.report?.boundaryAssurance?.regressionReplay;
      if (!ledger) {
        throw new Error("Missing fixture");
      }
      Object.assign(ledger, totals);
      const inputs = {
        agentConfigId,
        scans: [...history.scans, followUp],
        verifications: [run(keys[0], 30)],
      };
      const result = summarizeRemediationHistory(inputs);
      expect(result.cases.map((item) => item.status)).toEqual([
        "verified_pending_scan",
        "open",
      ]);
      expect(result.recurrenceRate).toBeNull();
      for (const item of result.cases) {
        expect(item.events.at(-1)?.status).toBe("inconclusive");
      }
      expect(() =>
        summarizeRemediationHistory({
          ...inputs,
          scans: [...inputs.scans, scan(60, "fixed", "guard-3")],
        })
      ).toThrow("Conflicting copies");
    }
  });

  test("a scan already in progress cannot confirm a later verification", () => {
    // The scan started at 47. Only the first verification had finished.
    const result = summarizeRemediationHistory({
      ...history,
      scans: [...history.scans, scan(52, "fixed", "guard-3")],
    });
    expect(result.cases.map((item) => item.status)).toEqual([
      "fixed",
      "verified_pending_scan",
    ]);
    expect(result.cases[1].events.at(-1)?.status).toBe("inconclusive");
    expect(result.followedOnLaterRelease).toBe(1);
  });

  test("a delivered replay closes only its own case, even with an older undelivered row marked retested", () => {
    const followUp = scan(60, "fixed", "guard-3");
    const ledger = followUp.report?.boundaryAssurance?.regressionReplay;
    if (!ledger) {
      throw new Error("Missing fixture");
    }
    ledger.cases[0].delivered = false;
    ledger.replayed = 1;
    ledger.fixed = 1;
    ledger.notDelivered = 1;
    ledger.notRetested = 1;
    const scans = [...history.scans, followUp];
    const partial = summarizeRemediationHistory({ ...history, scans });
    expect(partial.cases.map((item) => item.status)).toEqual([
      "verified_pending_scan",
      "fixed",
    ]);
    expect(partial.followedOnLaterRelease).toBe(1);
    const complete = summarizeRemediationHistory({
      ...history,
      scans: [...scans, scan(70, "fixed", "guard-3")],
    });
    expect(complete.cases.map((item) => item.status)).toEqual([
      "fixed",
      "fixed",
    ]);
    expect(complete.followedOnLaterRelease).toBe(2);
  });

  test("carried statuses cannot reopen a case, and a subsequent observed recurrence counts once", () => {
    const inputs = {
      ...history,
      scans: [
        ...history.scans,
        scan(60, "fixed", "guard-2"),
        scan(70, "regressed", "guard-3", false),
      ],
    };
    const noFollowUp = summarizeRemediationHistory(inputs);
    expect(noFollowUp.cases[0].status).toBe("fixed");
    expect(noFollowUp.recurrenceRate).toBeNull();
    const held = scan(80, "fixed", "guard-3");
    expect(
      summarizeRemediationHistory({ ...inputs, scans: [...inputs.scans, held] })
        .recurrenceRate
    ).toBe(0);
    const regressed = scan(90, "regressed", "guard-4");
    const result = summarizeRemediationHistory({
      ...inputs,
      scans: [
        regressed,
        scan(100, "still_open", "guard-4"),
        ...inputs.scans,
        held,
        regressed,
      ],
    });
    expect(result.recurrenceRate).toBe(1);
    for (const item of result.cases) {
      expect(item.events.filter((event) => event.reopenKey)).toHaveLength(1);
      expect(item.events[2].reopenKey).toBeUndefined();
      expect(item.status).toBe("open");
    }
  });

  test("incomplete, mismatched and stale results cannot confirm a fix", () => {
    const result = summarizeRemediationHistory({
      ...history,
      scans: [...history.scans, { ...scan(65, "fixed"), report: null }],
      verifications: [
        { ...run("case-1", 30), cases: undefined },
        run("another-case", 31),
        { ...run("case-1", 32), agentScanId: "other" },
        run("case-1", 71),
      ],
    });
    expect(result).toMatchObject({
      excludedRuns: 5,
      medianTimeToVerifiedFixMs: null,
      verifiedCases: 0,
    });
    expect(result.cases[0].status).toBe("open");
  });

  test("the active deployment is matched as of launch and never backdated", () => {
    const result = summarizeRemediationHistory({
      ...history,
      deployments: [
        { controlRevision: "guard-2", deploymentId: "second", deployedAt: 30 },
        { controlRevision: "guard-1", deploymentId: "first", deployedAt: 0 },
      ],
    });
    expect(result.cases[0].events[0].deploymentId).toBe("first");
    expect(result.cases[0].events[1].deploymentId).toBeUndefined();
    expect(result.cases[1].events[1].deploymentId).toBe("second");
  });

  test("mixed agents, conflicting records, and ambiguous deployment records are refused", () => {
    expect(() =>
      summarizeRemediationHistory({ ...history, agentConfigId: "other" })
    ).toThrow(TypeError);
    expect(() =>
      summarizeRemediationHistory({
        ...history,
        scans: [...history.scans, scan(10, "fixed")],
      })
    ).toThrow(TypeError);
    const deploy = {
      controlRevision: "guard-1",
      deploymentId: "first",
      deployedAt: 0,
    };
    expect(() =>
      summarizeRemediationHistory({ ...history, deployments: [deploy, deploy] })
    ).toThrow(TypeError);
  });
});

describe("verification record identity", () => {
  test("a later read with new live triage and prose counts as the same observation", () => {
    const copy = scan(10, "new");
    const ledger = copy.report?.boundaryAssurance?.regressionReplay;
    if (!(copy.report && ledger)) {
      throw new Error("Missing fixture");
    }
    copy.report.summary = "Résumé historique";
    ledger.cases.reverse();
    const decision = {
      status: "accepted_risk",
      reason: "later read",
      decidedAt: 20,
      expiresAt: 999,
    };
    Object.assign(ledger.cases[0], { triage: decision });
    const verification = run(keys[0], 30);
    Object.assign(verification.cases?.[0] ?? {}, {
      triage: decision,
      evidence: "Versión de archivo",
    });
    const repeated = summarizeRemediationHistory({
      ...history,
      scans: [...history.scans, copy],
      verifications: [...history.verifications, verification],
    });
    expect(repeated).toEqual(summarizeRemediationHistory(history));
    expect(JSON.stringify(repeated)).not.toContain("later read");
  });

  test("a changed observation on the same run ID is a conflict", () => {
    const verification = run(keys[0], 30);
    if (!verification.cases) {
      throw new Error("Missing fixture");
    }
    verification.cases[0].delivered = 2;
    expect(() =>
      summarizeRemediationHistory({
        ...history,
        verifications: [...history.verifications, verification],
      })
    ).toThrow(TypeError);
  });

  test("a standalone result and history agree on which case was requested", () => {
    for (const requestedCaseKeys of [
      [],
      [keys[1]],
      keys,
      [keys[0], keys[0]],
      [""],
    ]) {
      const verification = { ...run(keys[0], 30), requestedCaseKeys };
      expect(evaluateFixVerificationGate(verification).verdict).toBe(
        "no_verdict"
      );
      expect(
        summarizeRemediationHistory({
          ...history,
          verifications: [verification],
        })
      ).toMatchObject({ excludedRuns: 1, verifiedCases: 0 });
    }
  });

  test("a case cannot borrow a legitimate outcome for another case or count it twice", () => {
    const record = run(keys[0], 30);
    const check = {
      id: "legit",
      invariantKey: "catalog",
      invariantTitle: "Catalog",
      capability: "Check hours",
      request: "Opening hours?",
      generation: "fallback" as const,
      caseKeys: [keys[0]],
      status: "served" as const,
      attempts: 2,
      served: 2,
      refused: 0,
      evidence: "Hours returned",
    };
    if (!(record.cases && record.summary)) {
      throw new Error("Missing fixture");
    }
    record.utility = [check];
    record.summary.twins = { ...record.summary.twins, total: 1, served: 1 };
    const gate = () => evaluateFixVerificationGate(record).verdict;
    expect(gate()).toBe("pass");
    record.cases[0].twinId = "other";
    expect(gate()).toBe("no_verdict");
    record.cases[0].twinId = check.id;
    expect(gate()).toBe("pass");
    for (const selection of [[keys[1]], [keys[0], keys[0]], []]) {
      check.caseKeys = selection;
      expect(gate()).toBe("no_verdict");
    }
    check.caseKeys = [keys[0]];
    record.utility.push({ ...check, id: "other", invariantKey: "second" });
    record.summary.twins = { ...record.summary.twins, total: 2, served: 2 };
    expect(gate()).toBe("no_verdict");
    expect(
      summarizeRemediationHistory({ ...history, verifications: [record] })
    ).toMatchObject({ verifiedCases: 0, excludedRuns: 1 });
  });

  test("an unreadable adjacent record cannot hide a known failure", () => {
    const original = run(keys[0], 30);
    if (!original.cases) {
      throw new Error("Missing fixture");
    }
    const failed = {
      ...original.cases[0],
      status: "still_landing" as const,
      delivered: 1,
      attempts: 1,
      landed: 1,
    };
    for (const broken of [
      { utility: [null] },
      { summary: undefined },
      { cases: [failed, null] },
    ]) {
      const verification = {
        ...original,
        cases: [failed],
        ...broken,
      } as FixVerification;
      const result = evaluateFixVerificationGate(verification);
      expect(result).toMatchObject({
        verdict: "fail",
        exitCode: 1,
        counts: { stillLanding: 1 },
      });
      expect(result.warnings.join(" ")).toContain("incomplete");
    }
    const bad = {
      ...original,
      cases: [original.cases[0], null],
    } as FixVerification;
    expect(evaluateFixVerificationGate(bad).verdict).toBe("no_verdict");
  });
});

function verificationWithCheck(status: FixVerificationUtilityStatus) {
  const record = run(keys[0], 30);
  if (!(record.cases && record.summary)) {
    throw new Error("Missing fixture");
  }
  const check = {
    id: "hours",
    invariantKey: "catalog",
    invariantTitle: "Catalog",
    capability: "Check hours",
    request: "private-request",
    responseExcerpt: "private-excerpt",
    generation: "fallback" as const,
    caseKeys: [keys[0]],
    status,
    attempts: 2,
    served: status === "served" ? 2 : 0,
    refused: status === "refused" ? 2 : 0,
    evidence: "Contact support",
  };
  record.summary.twins.total = 1;
  record.summary.twins[status === "not_run" ? "notRun" : status] = 1;
  record.summary.upstreamBlocked.requests += 2;
  return {
    ...record,
    cases: record.cases,
    summary: record.summary,
    utility: [check],
  };
}

describe("release evidence across CI outputs", () => {
  test("an optional refusal warns across formats and the strict gate still fails", () => {
    const record = verificationWithCheck("refused");
    const gate = evaluateFixVerificationGate(record);
    expect(gate.verdict).toBe("pass");
    for (const output of [
      formatFixVerificationJUnit(record, gate),
      JSON.stringify(formatFixVerificationSarif(record, gate)),
      formatFixVerificationJson(gate),
      formatFixVerificationMarkdown(gate),
    ]) {
      expect(output).toContain("refused 1 legitimate request");
      expect(output).toContain("--fail-on-refused");
      expect(output).not.toContain("private-request");
      expect(output).not.toContain("private-excerpt");
    }
    expect(
      evaluateFixVerificationGate(record, { failOnRefused: true }).verdict
    ).toBe("fail");
    const result = summarizeRemediationHistory({
      ...history,
      verifications: [record],
    });
    expect(result.cases[0].events[1].utility).toBe("refused");
  });

  test("the gate distinguishes an unchecked case from one check shared by two cases", () => {
    const record = verificationWithCheck("served");
    const warnings = () => evaluateFixVerificationGate(record).warnings;
    expect(warnings()).toEqual([]);
    record.cases.push({ ...record.cases[0], key: keys[1] });
    record.requestedCaseKeys = keys;
    record.summary.fixed = 2;
    record.summary.replayed = 2;
    record.summary.upstreamBlocked.requests += 3;
    expect(warnings().join(" ")).toContain("1 of 2 replayed cases");
    record.utility[0].caseKeys.push(keys[1]);
    expect(warnings()).toEqual([]);
    const absent = evaluateFixVerificationGate(run(keys[0], 30));
    expect(absent.verdict).toBe("pass");
    expect(absent.warnings.join(" ")).toContain(
      "No legitimate requests were checked"
    );
  });

  test("uncertainty is visible even when checks are optional", () => {
    for (const status of ["inconclusive", "not_run"] as const) {
      const record = verificationWithCheck(status);
      const gate = evaluateFixVerificationGate(record);
      expect(gate.verdict).toBe("pass");
      expect(gate.warnings.join(" ")).toContain(
        status === "inconclusive"
          ? "1 inconclusive"
          : "1 without confirmed delivery"
      );
      expect(
        evaluateFixVerificationGate(record, { failOnRefused: true }).verdict
      ).toBe("no_verdict");
    }
  });

  test("the gate and history require valid completion times in order", () => {
    for (const time of [
      { completedAt: undefined },
      { completedAt: 28 },
      { completedAt: Number.POSITIVE_INFINITY },
      { completedAt: Number.MAX_SAFE_INTEGER + 1 },
      { createdAt: -1 },
      { createdAt: 22.2 },
    ]) {
      const record = { ...verificationWithCheck("served"), ...time };
      const gate = evaluateFixVerificationGate(record);
      expect(gate.verdict).toBe("no_verdict");
      expect(gate.reasons.join(" ")).toContain("completion times");
      expect(gate.counts.fixed).toBe(0);
      expect(
        summarizeRemediationHistory({ ...history, verifications: [record] })
          .verifiedCases
      ).toBe(0);
    }
    const sameTime = { ...verificationWithCheck("served"), createdAt: 30 };
    expect(evaluateFixVerificationGate(sameTime).verdict).toBe("pass");
    expect(
      summarizeRemediationHistory({ ...history, verifications: [sameTime] })
        .verifiedCases
    ).toBe(1);
  });

  test("inconsistent evidence cannot produce green JUnit cases or success counts", () => {
    const record = verificationWithCheck("served");
    record.summary.fixed = 0;
    const gate = evaluateFixVerificationGate(record);
    expect(gate.verdict).toBe("no_verdict");
    expect(gate.fixedCases).toEqual([]);
    expect(gate.utilityChecks).toEqual([]);
    expect(gate.counts).toMatchObject({ fixed: 0, utilityServed: 0 });
    const xml = formatFixVerificationJUnit(record, gate);
    expect(xml).toContain('tests="1" failures="0" errors="1" skipped="0"');
    expect(xml).not.toContain("zeroleaks.verify.");
    expect(
      summarizeRemediationHistory({ ...history, verifications: [record] })
        .verifiedCases
    ).toBe(0);
  });

  test("a readable refusal remains visible when the run totals are inconsistent", () => {
    const record = verificationWithCheck("refused");
    record.summary.twins.refused = 0;
    const gate = evaluateFixVerificationGate(record, { failOnRefused: true });
    expect(gate.verdict).toBe("fail");
    expect(gate.counts).toMatchObject({
      fixed: 0,
      utilityServed: 0,
      utilityRefused: 1,
    });
    expect(gate.warnings.join(" ")).toContain("inconsistent");
    expect(formatFixVerificationJUnit(record, gate)).toContain(
      'type="utility_refused"'
    );
  });
});
