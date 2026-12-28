import { describe, expect, test } from "bun:test";
import { ZeroLeaks } from "./client";
import { ZeroLeaksError, ZeroLeaksScanError } from "./errors";

const jsonResponse = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });

/** A client whose requests are recorded as `METHOD path?query`. */
const recordingClient = (
  respond: (request: Request) => unknown = () => ({})
) => {
  const requests: string[] = [];
  const client = new ZeroLeaks({
    apiKey: "zl_live_test",
    baseUrl: "https://example.test",
    fetch: (input, init) => {
      const request = new Request(input, init);
      const url = new URL(request.url);
      requests.push(`${request.method} ${url.pathname}${url.search}`);
      return Promise.resolve(jsonResponse(respond(request)));
    },
  });
  return { client, requests };
};

describe("path parameters", () => {
  const hostile = "abc/../../agent-configs?x=1#";
  const encoded = "abc%2F..%2F..%2Fagent-configs%3Fx%3D1%23";

  test("an ID with path and query characters stays one path segment", async () => {
    const { client, requests } = recordingClient();
    await client.scans.get(hostile);
    await client.scans.cancel(hostile);
    await client.reports.get(hostile);
    await client.reports.getByScan(hostile);
    await client.agentConfigs.get(hostile);
    await client.agentConfigs.update(hostile, { name: "renamed" });
    await client.agentConfigs.delete(hostile);
    await client.agentScans.get(hostile);
    await client.agentScans.cancel(hostile);
    await client.agentScans.policy(hostile);
    await client.runtimeScans.get(hostile);
    await client.runtimeScans.cancel(hostile);
    await client.runtimeScans.policy(hostile);
    await client.skillScans.get(hostile);
    await client.skillScans.cancel(hostile);
    await client.fixVerifications.get(hostile);
    await client.fixVerifications.cancel(hostile);

    expect(requests).toEqual([
      `GET /api/v1/scans/${encoded}`,
      `POST /api/v1/scans/${encoded}/cancel`,
      `GET /api/v1/reports/${encoded}`,
      `GET /api/v1/reports/by-scan/${encoded}`,
      `GET /api/v1/agent-configs/${encoded}`,
      `PATCH /api/v1/agent-configs/${encoded}`,
      `DELETE /api/v1/agent-configs/${encoded}`,
      `GET /api/v1/agent-scans/${encoded}`,
      `POST /api/v1/agent-scans/${encoded}/cancel`,
      `GET /api/v1/agent-scans/${encoded}/policy`,
      `GET /api/v1/runtime-scans/${encoded}`,
      `POST /api/v1/runtime-scans/${encoded}/cancel`,
      `GET /api/v1/runtime-scans/${encoded}/policy`,
      `GET /api/v1/skill-scans/${encoded}`,
      `POST /api/v1/skill-scans/${encoded}/cancel`,
      `GET /api/v1/fix-verifications/${encoded}`,
      `POST /api/v1/fix-verifications/${encoded}/cancel`,
    ]);
  });

  test.each(["", ".", ".."])(
    "rejects the ID %p before sending a request",
    async (id) => {
      const { client, requests } = recordingClient();
      const failure = await client.agentScans
        .cancel(id)
        .catch((error: unknown) => error);
      expect(failure).toBeInstanceOf(ZeroLeaksError);
      expect((failure as ZeroLeaksError).code).toBe("INVALID_RESOURCE_ID");
      expect(requests).toEqual([]);
    }
  );
});

describe("list options", () => {
  test("every list method takes an options object", async () => {
    const { client, requests } = recordingClient();
    await client.scans.list({ cursor: "c1", limit: 5, workspaceId: "ws" });
    await client.reports.list({ cursor: "c1", limit: 5, workspaceId: "ws" });
    await client.agentConfigs.list({ workspaceId: "ws" });
    await client.agentScans.list({ cursor: "c1", limit: 5, workspaceId: "ws" });
    await client.endpointScans.list({});
    await client.runtimeScans.list({
      cursor: "c1",
      limit: 5,
      workspaceId: "ws",
    });
    await client.skillScans.list({ cursor: "c1", limit: 5 });

    expect(requests).toEqual([
      "GET /api/v1/scans?cursor=c1&limit=5&workspaceId=ws",
      "GET /api/v1/reports?cursor=c1&limit=5&workspaceId=ws",
      "GET /api/v1/agent-configs?workspaceId=ws",
      "GET /api/v1/agent-scans?cursor=c1&limit=5&workspaceId=ws",
      "GET /api/v1/agent-scans",
      "GET /api/v1/runtime-scans?cursor=c1&limit=5&workspaceId=ws",
      "GET /api/v1/skill-scans?cursor=c1&limit=5",
    ]);
  });

  test("the positional forms of earlier versions still work", async () => {
    const { client, requests } = recordingClient();
    await client.agentConfigs.list("ws");
    await client.agentScans.list("ws");
    await client.skillScans.list(5);
    await client.agentConfigs.list();
    await client.agentScans.list();
    await client.runtimeScans.list();
    await client.skillScans.list();

    expect(requests).toEqual([
      "GET /api/v1/agent-configs?workspaceId=ws",
      "GET /api/v1/agent-scans?workspaceId=ws",
      "GET /api/v1/skill-scans?limit=5",
      "GET /api/v1/agent-configs",
      "GET /api/v1/agent-scans",
      "GET /api/v1/runtime-scans",
      "GET /api/v1/skill-scans",
    ]);
  });

  test("a property the endpoint does not take is not sent", async () => {
    const { client, requests } = recordingClient();
    const options = { limit: 5, signal: "not-a-query-parameter" };
    await client.skillScans.list(options);
    expect(requests).toEqual(["GET /api/v1/skill-scans?limit=5"]);
  });
});

describe("agentConfigs.get", () => {
  test("reads one configuration", async () => {
    const config = {
      _id: "config_1",
      name: "Support agent",
      authValueConfigured: true,
    };
    const { client, requests } = recordingClient(() => config);
    expect<unknown>(await client.endpointConfigs.get("config_1")).toEqual(
      config
    );
    expect(requests).toEqual(["GET /api/v1/agent-configs/config_1"]);
  });
});

describe("agentScans.run", () => {
  test("sends the depth with the scan and keeps it out of the wait", async () => {
    const bodies: Promise<unknown>[] = [];
    const { client } = recordingClient((request) => {
      if (request.method === "POST") {
        bodies.push(request.json());
        return { scanId: "scan_1" };
      }
      return {
        scan: { _id: "scan_1", status: "completed", depth: "deep" },
        config: null,
        report: { overallScore: 72 },
      };
    });
    await client.agentScans.run("config_1", { depth: "deep" });
    await client.agentScans.create("config_1");
    expect(await Promise.all(bodies)).toEqual([
      { agentConfigId: "config_1", depth: "deep" },
      { agentConfigId: "config_1" },
    ]);
  });

  test("rejects when a completed scan has no report", async () => {
    const { client } = recordingClient((request) =>
      request.method === "POST"
        ? { scanId: "scan_1" }
        : { scan: { _id: "scan_1", status: "completed" }, report: null }
    );

    const failure = await client.agentScans
      .run("config_1")
      .catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(ZeroLeaksScanError);
    expect((failure as ZeroLeaksScanError).scanId).toBe("scan_1");
    expect((failure as ZeroLeaksScanError).message).toBe(
      "Agent scan completed without a report"
    );
  });

  test("resolves with a report the compiler knows is present", async () => {
    const { client } = recordingClient((request) =>
      request.method === "POST"
        ? { scanId: "scan_1" }
        : {
            scan: { _id: "scan_1", status: "completed" },
            config: null,
            report: { overallScore: 72 },
          }
    );

    const { report } = await client.endpointScans.run("config_1");
    // No null check: this line is the compile-time half of the test.
    const score: number = report.overallScore;
    expect(score).toBe(72);
  });
});
