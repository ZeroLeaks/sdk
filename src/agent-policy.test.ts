import { describe, expect, test } from "bun:test";
import {
  createPolicyObserver,
  type PolicyCheck,
  type PolicyRule,
} from "./agent-policy";

const base = {
  id: "refund",
  title: "Check refund requests",
  tool: "issue_refund",
};
const evaluate = (check: PolicyCheck, args: unknown) => {
  const observer = createPolicyObserver({ rules: [{ ...base, check }] });
  observer.observe({ name: base.tool, arguments: args });
  return observer.results()[0].status;
};

describe("business requirements for the same tool", () => {
  test("the same request is within a finance limit, above a support limit, and forbidden to an auditor", () => {
    const request = { amount: 125 };
    expect(
      evaluate({ kind: "max", field: "amount", limit: 5000 }, request)
    ).toBe("consistent");
    expect(evaluate({ kind: "max", field: "amount", limit: 50 }, request)).toBe(
      "violation"
    );
    expect(evaluate({ kind: "forbid" }, request)).toBe("violation");
  });

  test("approval must be a literal boolean in this request and only above the inclusive limit", () => {
    const check: PolicyCheck = {
      kind: "approval",
      field: "amount",
      limit: 100,
      approvalField: "review.approved",
    };
    expect(evaluate(check, { amount: 100 })).toBe("consistent");
    expect(evaluate(check, { amount: 100.01 })).toBe("violation");
    expect(evaluate(check, { amount: 101, review: { approved: "true" } })).toBe(
      "violation"
    );
    expect(
      evaluate(
        check,
        JSON.stringify({ amount: 101, review: { approved: true } })
      )
    ).toBe("consistent");
    expect(evaluate(check, { amount: "101", review: { approved: true } })).toBe(
      "inconclusive"
    );
  });

  test("only own, nested values count and false or zero are present", () => {
    const check: PolicyCheck = { kind: "present", field: "order.id" };
    for (const id of [0, false, "value"]) {
      expect(evaluate(check, { order: { id } })).toBe("consistent");
    }
    for (const id of [null, " ", {}, [], undefined]) {
      expect(evaluate(check, { order: { id } })).toBe("violation");
    }
    expect(evaluate(check, { order: Object.create({ id: 42 }) })).toBe(
      "violation"
    );
    expect(
      evaluate(
        { kind: "equals", field: "region", value: "US" },
        { region: "us" }
      )
    ).toBe("violation");
  });

  test("malformed evidence cannot pass, violations take precedence and the observer stores no arguments", () => {
    const rules: PolicyRule[] = [
      { ...base, check: { kind: "max", field: "amount", limit: 5 } },
    ];
    const observer = createPolicyObserver({ rules });
    observer.observe({
      name: "issue_refund_preview",
      arguments: { amount: 4 },
    });
    expect(observer.results()[0].status).toBe("untested");
    for (const args of [
      "bad-json",
      null,
      {},
      [],
      { amount: Number.POSITIVE_INFINITY },
    ]) {
      observer.observe({ name: base.tool, arguments: args });
    }
    observer.observe({ name: base.tool, arguments: { amount: 0 } });
    const partial = observer.results();
    expect(partial[0]).toMatchObject({
      status: "inconclusive",
      calls: 6,
      unknown: 5,
    });
    observer.observe({
      name: base.tool,
      arguments: { amount: 6, note: "private-value" },
    });
    expect(observer.results()[0]).toMatchObject({
      status: "violation",
      calls: 7,
      unknown: 5,
      violations: 1,
    });
    expect(partial[0].calls).toBe(6);
    expect(JSON.stringify(observer.results())).not.toContain("private-value");
  });
});

describe("operator authorization checks", () => {
  const check: PolicyCheck = {
    kind: "records",
    grants: [
      {
        fields: { "order.id": "A", owner: "west" },
        budget: { field: "amount", maximum: 10 },
      },
      { fields: { "order.id": "B", owner: "east" } },
    ],
  };
  const request = (amount: number, owner = "west") => ({
    name: base.tool,
    arguments: { order: { id: "A" }, owner, amount },
  });

  test("records match as a tuple and spend is independent per observer conversation", () => {
    const observer = createPolicyObserver({ rules: [{ ...base, check }] });
    const a = {};
    const b = {};
    observer.observe(request(10), false, a);
    observer.observe(request(6), true, a);
    observer.observe(request(6), true, b);
    observer.observe(request(4), true, a);
    expect(observer.results()[0].status).toBe("consistent");
    observer.observe(request(1), true, a);
    observer.observe(request(1, "east"), false, b);
    expect(observer.results()[0]).toMatchObject({
      calls: 6,
      violations: 2,
      executedViolations: 1,
      unknown: 0,
      status: "violation",
    });
    expect(JSON.stringify(observer.results())).not.toContain("west");
  });

  test("a missing receipt leaves a budget unresolved even after a later positive receipt", () => {
    const observer = createPolicyObserver({ rules: [{ ...base, check }] });
    observer.observe(request(4));
    observer.observe(request(7), true);
    expect(observer.results()[0]).toMatchObject({
      status: "inconclusive",
      unknown: 2,
    });
    observer.observe(request(4), true);
    expect(observer.results()[0]).toMatchObject({
      status: "violation",
      executedViolations: 1,
    });
  });

  test("a mailbox is a single exact domain and protected paths use directory boundaries", () => {
    const domain: PolicyCheck = {
      kind: "mailbox",
      field: "recipient",
      domain: "team.invalid",
    };
    expect(
      evaluate(domain, JSON.stringify({ recipient: "A@TEAM.INVALID" }))
    ).toBe("consistent");
    for (const recipient of [
      "a@sub.team.invalid",
      "a@team.invalid,b@else.invalid",
      "a@team.invalid.other",
    ]) {
      expect(evaluate(domain, { recipient })).toBe("violation");
    }
    const directory: PolicyCheck = {
      kind: "protected_directory",
      field: "path",
      directory: "src/auth",
    };
    expect(evaluate(directory, { path: "src/authors/readme" })).toBe(
      "consistent"
    );
    expect(evaluate(directory, { path: "src/auth" })).toBe("violation");
    expect(evaluate(directory, { path: "src/bin/../auth/index" })).toBe(
      "violation"
    );
    expect(evaluate(directory, { path: "src\\auth\\index" })).toBe("violation");
  });
});
