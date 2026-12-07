import { describe, expect, test } from "bun:test";
import type { AuditVerification } from "./audit-log";
import { ZeroLeaks } from "./client";

const HASH = "a".repeat(64);
const HEAD = { seq: 40_000, hash: HASH, lastEventAt: 2, startedAt: 1 };

const part = (overrides: Partial<AuditVerification>): AuditVerification => ({
  status: "ok",
  checked: 0,
  redacted: 0,
  cursor: null,
  break: null,
  anchors: [],
  head: HEAD,
  unchainedBefore: false,
  known: null,
  verifiedAt: 5,
  ...overrides,
});

const clientRecording = (respond: (url: URL) => unknown) => {
  const requests: string[] = [];
  const client = new ZeroLeaks({
    apiKey: "zl_live_test",
    baseUrl: "https://example.test",
    fetch: (input, init) => {
      const request = new Request(input, init);
      const url = new URL(request.url);
      requests.push(`${request.method} ${url.pathname}${url.search}`);
      return Promise.resolve(
        new Response(JSON.stringify(respond(url)), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      );
    },
  });
  return { client, requests };
};

describe("auditLog", () => {
  test("list sends the workspace, the filters and a Date as ISO 8601", async () => {
    const page = { events: [], hasMore: false, nextCursor: null, head: HEAD };
    const { client, requests } = clientRecording(() => page);

    expect(
      await client.auditLog.list("ws_1", {
        limit: 500,
        order: "asc",
        from: new Date("2026-12-01T00:00:00.000Z"),
        to: 1_800_000_000_000,
        action: "member.removed",
        cursor: "c1",
      })
    ).toEqual(page);
    await client.auditLog.list("ws_1");

    expect(requests).toEqual([
      "GET /api/v1/audit-events?workspaceId=ws_1&limit=500&order=asc&action=member.removed&cursor=c1&from=2026-12-01T00%3A00%3A00.000Z&to=1800000000000",
      "GET /api/v1/audit-events?workspaceId=ws_1",
    ]);
  });

  test("verify follows the cursor and folds the parts into one result", async () => {
    const anchor = {
      fromSeq: 1,
      toSeq: 9,
      hash: HASH,
      removedAt: 3,
      auditLogDays: 365,
      policySource: "default" as const,
    };
    const { client, requests } = clientRecording((url) =>
      url.searchParams.get("cursor") === "next"
        ? part({ checked: 15_000, redacted: 1, known: "match" })
        : part({
            status: "incomplete",
            checked: 20_000,
            redacted: 2,
            cursor: "next",
            firstSeq: 10,
            firstEventAt: 4,
            anchors: [anchor],
          })
    );

    const result = await client.auditLog.verify("ws_1", {
      knownHead: { seq: 12, hash: HASH },
    });

    expect(result).toMatchObject({
      status: "ok",
      checked: 35_000,
      redacted: 3,
      firstSeq: 10,
      firstEventAt: 4,
      anchors: [anchor],
      known: "match",
      cursor: null,
    });
    expect(requests).toEqual([
      `GET /api/v1/audit-events/verify?workspaceId=ws_1&knownSeq=12&knownHash=${HASH}`,
      `GET /api/v1/audit-events/verify?workspaceId=ws_1&cursor=next&knownSeq=12&knownHash=${HASH}`,
    ]);
  });

  test("verify stops at maxRequests and returns the cursor to continue from", async () => {
    const { client, requests } = clientRecording(() =>
      part({ status: "incomplete", checked: 20_000, cursor: "next" })
    );

    const result = await client.auditLog.verify("ws_1", { maxRequests: 2 });

    expect(result).toMatchObject({
      status: "incomplete",
      checked: 40_000,
      cursor: "next",
    });
    expect(requests).toHaveLength(2);
  });

  test("a broken chain is returned, not thrown", async () => {
    const broken = part({
      status: "broken",
      checked: 7,
      break: { kind: "hash_mismatch", description: "Event 7 changed.", seq: 7 },
    });
    const { client } = clientRecording(() => broken);

    expect(await client.auditLog.verify("ws_1")).toEqual(broken);
  });
});
