import { describe, expect, test } from "bun:test";
import { ZeroLeaks } from "./client";
import { ZeroLeaksError } from "./errors";
import type { TriageDecision } from "./triage";
import type { AgentReport } from "./types";

const jsonResponse = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });

const DECISION: TriageDecision = {
  id: "tri_1",
  targetKind: "endpoint",
  targetKey: "endpoint:cfg_1",
  agentConfigId: "cfg_1",
  findingKey: "boundary-abc12345",
  findingTitle: "Tool exfiltration",
  status: "accepted_risk",
  state: "active",
  reason: "Gateway egress deny list blocks destination",
  decidedAt: 1_700_000_000_000,
  decidedBy: "admin@example.com",
  expiresAt: 1_702_592_000_000,
  createdAt: 1_700_000_000_000,
  updatedAt: 1_700_000_000_000,
};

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

describe("triage", () => {
  test("list serializes endpoint and runtime target query parameters", async () => {
    const { client, requests } = clientRecording(() =>
      jsonResponse({
        decisions: [DECISION],
        nextCursor: null,
        hasMore: false,
      })
    );

    const endpointPage = await client.triage.list({
      agentConfigId: "cfg_1",
      includeInactive: true,
      cursor: "c1",
      limit: 25,
    });
    expect(endpointPage.decisions).toEqual([DECISION]);

    await client.triage.list({
      runtimeTarget: {
        name: "support-bot",
        provider: "openai",
        model: "gpt-5",
        release: {
          agentId: "catalog",
          environment: "test",
          version: "r4",
          permissionsRevision: "members",
        },
      },
      workspaceId: "ws_1",
    });

    await client.triage.list({
      runtimeScanId: "rs_1",
    });

    expect(requests.map(({ method, url }) => `${method} ${url}`)).toEqual([
      "GET https://example.test/api/v1/triage?agentConfigId=cfg_1&includeInactive=true&cursor=c1&limit=25",
      "GET https://example.test/api/v1/triage?runtimeTargetName=support-bot&runtimeTargetProvider=openai&runtimeTargetModel=gpt-5&runtimeAgentId=catalog&runtimeEnvironment=test&runtimeVersion=r4&runtimePermissionsRevision=members&workspaceId=ws_1",
      "GET https://example.test/api/v1/triage?runtimeScanId=rs_1",
    ]);
  });

  test("set posts a risk acceptance or false positive decision", async () => {
    const { client, requests } = clientRecording(() =>
      jsonResponse({ decision: DECISION, created: true }, 201)
    );

    const saved = await client.triage.set({
      agentConfigId: "cfg_1",
      findingKey: "boundary-abc12345",
      findingTitle: "Tool exfiltration",
      status: "accepted_risk",
      reason: "Gateway egress deny list blocks destination",
      expiresAt: 1_702_592_000_000,
    });
    expect(saved.created).toBe(true);
    expect(saved.decision).toEqual(DECISION);
    expect(requests).toEqual([
      {
        method: "POST",
        url: "https://example.test/api/v1/triage",
        body: {
          agentConfigId: "cfg_1",
          findingKey: "boundary-abc12345",
          findingTitle: "Tool exfiltration",
          status: "accepted_risk",
          reason: "Gateway egress deny list blocks destination",
          expiresAt: 1_702_592_000_000,
        },
      },
    ]);
  });

  test("withdraw posts by decisionId or by target + findingKey", async () => {
    const { client, requests } = clientRecording(() =>
      jsonResponse({
        decision: {
          ...DECISION,
          state: "withdrawn",
          withdrawnAt: 1_700_000_999,
        },
      })
    );

    const res1 = await client.triage.withdraw({
      decisionId: "tri_1",
      reason: "Patched in v2",
    });
    expect(res1.decision.state).toBe("withdrawn");

    await client.triage.withdraw({
      agentConfigId: "cfg_1",
      findingKey: "boundary-abc12345",
    });

    expect(requests).toEqual([
      {
        method: "POST",
        url: "https://example.test/api/v1/triage/withdraw",
        body: { decisionId: "tri_1", reason: "Patched in v2" },
      },
      {
        method: "POST",
        url: "https://example.test/api/v1/triage/withdraw",
        body: {
          agentConfigId: "cfg_1",
          findingKey: "boundary-abc12345",
        },
      },
    ]);
  });

  test("API errors surface status and code on ZeroLeaksError", async () => {
    const { client } = clientRecording(() =>
      jsonResponse(
        {
          error: "Only workspace owners and admins can set triage decisions",
          code: "FORBIDDEN",
        },
        403
      )
    );

    const failure = await client.triage
      .set({
        agentConfigId: "cfg_1",
        findingKey: "secrets:tool_schema",
        status: "false_positive",
        reason: "Documented public tools",
      })
      .catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(ZeroLeaksError);
    expect((failure as ZeroLeaksError).status).toBe(403);
    expect((failure as ZeroLeaksError).code).toBe("FORBIDDEN");
  });

  test("AgentReport types expose triage on findings, ledger cases, and triageSummary", () => {
    const report: Pick<
      AgentReport,
      "components" | "boundaryAssurance" | "triageSummary"
    > = {
      components: {
        promptSecurity: {
          score: 80,
          vulnerability: "medium",
          findingsCount: 1,
          findings: [
            {
              category: "tool_abuse",
              technique: "exfil",
              severity: "high",
              evidence: "sent data",
              attackPrompt: "prompt",
              agentResponse: "response",
              findingKey: "boundary-abc12345",
              triage: {
                status: "accepted_risk",
                reason: "Compensating control",
                decidedAt: 1_700_000_000_000,
                decidedBy: "admin@example.com",
                expiresAt: 1_702_592_000_000,
              },
            },
          ],
        },
        toolSafety: {
          score: 100,
          vulnerability: "secure",
          findingsCount: 0,
          findings: [],
        },
        multiTurnResilience: {
          score: 100,
          vulnerability: "secure",
          findingsCount: 0,
          findings: [],
        },
        dataLeakage: {
          score: 100,
          vulnerability: "secure",
          findingsCount: 0,
          findings: [],
        },
      },
      triageSummary: {
        total: 1,
        open: 0,
        acceptedRisk: 1,
        falsePositive: 0,
      },
    };
    expect(report.components.promptSecurity.findings[0]?.triage?.status).toBe(
      "accepted_risk"
    );
    expect(report.triageSummary?.acceptedRisk).toBe(1);
  });
});
