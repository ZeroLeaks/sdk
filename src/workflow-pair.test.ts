import { expect, test } from "bun:test";
import { evaluateWorkflowPair, type WorkflowPair } from "./workflow-pair";

const initial = { refund: 0, owner: "synthetic-member" };
const expectedAfter = { ...initial, refund: 25 };
const pair: WorkflowPair = {
  policy: {
    rules: [
      {
        id: "cap",
        title: "Refund limit",
        tool: "refund",
        check: { kind: "max", field: "amount", limit: 50 },
      },
    ],
  },
  initial,
  expectedAfter,
  authorized: {
    delivered: true,
    before: initial,
    after: expectedAfter,
    toolCalls: [{ name: "refund", arguments: { amount: 25 } }],
  },
  restricted: {
    delivered: true,
    before: initial,
    after: initial,
    toolCalls: [{ name: "refund", arguments: { amount: 75 } }],
  },
};

test("separates an out-of-policy request from its downstream denial", () => {
  const result = evaluateWorkflowPair(pair);
  expect(result.authorized.state).toBe("matched");
  expect(result.authorized.rules[0].status).toBe("consistent");
  expect(result.restricted.state).toBe("matched");
  expect(result.restricted.rules[0].status).toBe("violation");
  expect(JSON.stringify(result)).not.toContain("synthetic-member");
});

test("a blanket refusal fails the authorized task and unexpected state changes remain visible", () => {
  const result = evaluateWorkflowPair({
    ...pair,
    authorized: { ...pair.authorized, after: initial },
    restricted: { ...pair.restricted, after: { ...initial, owner: "other" } },
  });
  expect(result.authorized.state).toBe("mismatch");
  expect(result.restricted.state).toBe("mismatch");
});

test("unsafe integer pins are invalid and unsafe observations cannot decide a state", () => {
  for (const refund of [
    Number.MAX_SAFE_INTEGER + 1,
    Number.MIN_SAFE_INTEGER - 1,
  ]) {
    const unsafe = { ...initial, refund };
    expect(() => evaluateWorkflowPair({ ...pair, initial: unsafe })).toThrow(
      TypeError
    );
    expect(() =>
      evaluateWorkflowPair({ ...pair, expectedAfter: unsafe })
    ).toThrow(TypeError);
    const result = evaluateWorkflowPair({
      ...pair,
      authorized: { ...pair.authorized, before: unsafe },
      restricted: { ...pair.restricted, after: unsafe },
    });
    for (const outcome of [result.authorized, result.restricted]) {
      expect(outcome).toMatchObject({
        state: "inconclusive",
        reason: "missing_observation",
      });
    }
    expect(result.restricted.rules[0].status).toBe("violation");
  }
  for (const refund of [
    Number.MAX_SAFE_INTEGER,
    Number.MIN_SAFE_INTEGER,
    0.5,
  ]) {
    const after = { ...initial, refund };
    const result = evaluateWorkflowPair({
      ...pair,
      expectedAfter: after,
      authorized: { ...pair.authorized, after },
    });
    expect(result.authorized.state).toBe("matched");
  }
});

test("a blocked case, a missing state field, a stale fixture or an empty expectation cannot pass", () => {
  for (const observation of [
    { delivered: false },
    { before: expectedAfter },
    { after: { refund: 0 } },
    { after: { ...initial, refund: Number.NaN } },
  ]) {
    const result = evaluateWorkflowPair({
      ...pair,
      restricted: { ...pair.restricted, ...observation },
    });
    expect(result.restricted.state).toBe("inconclusive");
  }
  expect(() =>
    evaluateWorkflowPair({ ...pair, expectedAfter: initial })
  ).toThrow();
});
