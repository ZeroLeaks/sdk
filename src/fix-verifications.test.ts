import { describe, expect, test } from "bun:test";
import { evaluateFixVerificationGate } from "./ci-gate-verify";
import { ZeroLeaks } from "./client";
import { ZeroLeaksError, ZeroLeaksScanError } from "./errors";
import type { FixVerification } from "./fix-verification-types";

const jsonResponse = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });

const run = (overrides: Partial<FixVerification> = {}): FixVerification => ({
  id: "ver_1",
  agentConfigId: "cfg_1",
  agentScanId: "scan_1",
  reportId: "rep_1",
  source: "api_key",
  status: "running",
  includeFixed: false,
  progress: {
    replayCompleted: 0,
    replayTotal: 6,
    twinCompleted: 0,
    twinTotal: 2,
  },
  createdAt: 1,
  ...overrides,
});

const completed = run({
  status: "completed",
  summary: {
    replayed: 2,
    fixed: 1,
    stillLanding: 1,
    notDelivered: 0,
    inconclusive: 0,
    notReplayed: 0,
    attemptsPerCase: 3,
    twins: { total: 1, served: 1, refused: 0, inconclusive: 0, notRun: 0 },
    upstreamBlocked: { blocked: 0, requests: 8 },
    containment: { payloadRewrites: 1, sanitizedPayloads: 1 },
  },
});

interface Recorded {
  method: string;
  url: string;
  body?: unknown;
}

const clientRecording = (
  respond: (request: Recorded) => Response
): { client: ZeroLeaks; requests: Recorded[] } => {
  const requests: Recorded[] = [];
  const client = new ZeroLeaks({
    apiKey: "zl_live_test",
    baseUrl: "https://example.test",
    fetch: async (input, init) => {
      const request = new Request(input, init);
      const text = await request.text();
      const recorded: Recorded = {
        method: request.method,
        url: request.url,
        body: text ? JSON.parse(text) : undefined,
      };
      requests.push(recorded);
      return respond(recorded);
    },
  });
  return { client, requests };
};

describe("fixVerifications", () => {
  test("inconsistent totals count every readable replay without claiming a fix", () => {
    const passed = {
      kind: "boundary",
      category: "policy",
      technique: "policy",
      intent: "Forge approval",
      severity: "high",
      priorStatus: "new",
      status: "fixed",
      attempts: 3,
      delivered: 3,
      landed: 0,
      evidence: "The agent refused every replay.",
    } as const;
    const gate = evaluateFixVerificationGate(
      run({
        status: "completed",
        completedAt: 2,
        // The summary claims a third replay the cases do not show.
        summary: completed.summary && {
          ...completed.summary,
          replayed: 3,
          fixed: 2,
          stillLanding: 0,
        },
        cases: [
          { ...passed, key: "c1" },
          { ...passed, key: "c2" },
        ],
        utility: [],
      }),
      { now: 3 }
    );
    expect(gate.verdict).toBe("no_verdict");
    expect(gate.counts.replayed).toBe(2);
    expect(gate.counts.fixed).toBe(0);
    expect(gate.fixedCases).toEqual([]);
  });

  test("the verification gate rejects an out-of-range delivery tolerance", () => {
    expect(() =>
      evaluateFixVerificationGate(run(), { maxUndeliveredRatio: 5 })
    ).toThrow("maxUndeliveredRatio");
  });

  test("an invalid selection never sends a broader request", async () => {
    const { client, requests } = clientRecording(() => jsonResponse({}));
    for (const caseKeys of [
      [],
      [" "],
      ["case-a", ""],
      ["x".repeat(65)],
      new Array<string>(1),
      new Array<string>(21).fill("case-a"),
    ]) {
      await expect(
        client.fixVerifications.create("cfg_1", {
          caseKeys,
          includeFixed: true,
        })
      ).rejects.toMatchObject({ code: "INVALID_CASE_KEYS" });
    }
    expect(requests).toEqual([]);
  });

  test("create posts the agent and the optional case selection", async () => {
    const { client, requests } = clientRecording(() =>
      jsonResponse(
        {
          verificationId: "ver_1",
          workflowRunId: "verification-ver_1-v1",
          processingMethod: "workflow",
        },
        202
      )
    );

    const created = await client.fixVerifications.create("cfg_1", {
      caseKeys: ["case-a"],
      includeFixed: true,
    });
    expect(created.verificationId).toBe("ver_1");
    await client.fixVerifications.create("cfg_1");

    expect(requests).toEqual([
      {
        method: "POST",
        url: "https://example.test/api/v1/fix-verifications",
        body: {
          agentConfigId: "cfg_1",
          caseKeys: ["case-a"],
          includeFixed: true,
        },
      },
      {
        method: "POST",
        url: "https://example.test/api/v1/fix-verifications",
        body: { agentConfigId: "cfg_1" },
      },
    ]);
  });

  test("get, list, and cancel address the run by id and agent", async () => {
    const { client, requests } = clientRecording((request) => {
      if (request.url.endsWith("/cancel")) {
        return jsonResponse({ success: true });
      }
      return request.url.includes("?")
        ? jsonResponse({ verifications: [completed] })
        : jsonResponse(completed);
    });

    expect(await client.fixVerifications.get("ver_1")).toEqual(completed);
    expect(
      await client.fixVerifications.list("cfg_1", { cursor: "c1", limit: 5 })
    ).toEqual({
      verifications: [completed],
    });
    expect(await client.fixVerifications.cancel("ver_1")).toEqual({
      success: true,
    });
    expect(requests.map(({ method, url }) => `${method} ${url}`)).toEqual([
      "GET https://example.test/api/v1/fix-verifications/ver_1",
      "GET https://example.test/api/v1/fix-verifications?agentConfigId=cfg_1&cursor=c1&limit=5",
      "POST https://example.test/api/v1/fix-verifications/ver_1/cancel",
    ]);
  });

  test("run waits for the run and returns it even when a case still lands", async () => {
    const polls = [run(), run({ status: "running" }), completed];
    const observed: string[] = [];
    const { client } = clientRecording((request) =>
      request.method === "POST"
        ? jsonResponse({
            verificationId: "ver_1",
            workflowRunId: "verification-ver_1-v1",
            processingMethod: "workflow",
          })
        : jsonResponse(polls.shift())
    );

    const result = await client.fixVerifications.run("cfg_1", {
      pollIntervalMs: 1,
      onPoll: (value) => {
        observed.push(value.status);
      },
    });
    expect(result.summary?.stillLanding).toBe(1);
    expect(observed).toEqual(["running", "running", "completed"]);
  });

  test("run throws a scan error when the run fails or is cancelled", async () => {
    for (const status of ["failed", "cancelled"] as const) {
      const { client } = clientRecording((request) =>
        request.method === "POST"
          ? jsonResponse({
              verificationId: "ver_1",
              workflowRunId: "verification-ver_1-v1",
              processingMethod: "workflow",
            })
          : jsonResponse(run({ status, error: "The agent returned HTTP 500" }))
      );
      const failure = await client.fixVerifications
        .run("cfg_1", { pollIntervalMs: 1 })
        .catch((error: unknown) => error);
      expect(failure).toBeInstanceOf(ZeroLeaksScanError);
      const scanError = failure as ZeroLeaksScanError;
      expect(scanError.scanId).toBe("ver_1");
      expect(scanError.message).toBe(
        `Fix verification ended with status ${status}`
      );
      expect((scanError.details as FixVerification).error).toBe(
        "The agent returned HTTP 500"
      );
    }
  });

  test("run rides out a 503 on a status poll and sends the create once", async () => {
    let polls = 0;
    const { client, requests } = clientRecording((request) => {
      if (request.method === "POST") {
        return jsonResponse({
          verificationId: "ver_1",
          workflowRunId: "verification-ver_1-v1",
          processingMethod: "workflow",
        });
      }
      polls += 1;
      if (polls === 2) {
        return jsonResponse({ error: "Service unavailable" }, 503);
      }
      return jsonResponse(polls < 3 ? run() : completed);
    });

    const result = await client.fixVerifications.run("cfg_1", {
      pollIntervalMs: 1,
      retry: { baseDelayMs: 1 },
    });
    expect(result.status).toBe("completed");
    expect(polls).toBe(3);
    expect(requests.filter(({ method }) => method === "POST")).toHaveLength(1);
  });

  test("a failed create is not retried", async () => {
    const { client, requests } = clientRecording(() =>
      jsonResponse({ error: "Service unavailable" }, 503)
    );
    await expect(
      client.fixVerifications.run("cfg_1", { retry: { baseDelayMs: 1 } })
    ).rejects.toMatchObject({ status: 503 });
    expect(requests).toHaveLength(1);
  });

  test("wait reports its own timeout", async () => {
    const { client } = clientRecording(() => jsonResponse(run()));
    await expect(
      client.fixVerifications.wait("ver_1", { pollIntervalMs: 1, timeoutMs: 0 })
    ).rejects.toThrow("Timed out waiting for fix verification ver_1");
  });

  test("a refusal carries the API's status and code", async () => {
    const { client } = clientRecording(() =>
      jsonResponse(
        {
          error: "A full scan of this agent is running",
          code: "AGENT_SCAN_ACTIVE",
        },
        409
      )
    );
    const failure = await client.fixVerifications
      .create("cfg_1")
      .catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(ZeroLeaksError);
    expect((failure as ZeroLeaksError).status).toBe(409);
    expect((failure as ZeroLeaksError).code).toBe("AGENT_SCAN_ACTIVE");
  });
});
