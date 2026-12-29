import { expect, test } from "bun:test";
import { argumentsObject } from "./agent-policy";
import { parseEvidenceJson } from "./evidence-json";

test("evidence JSON rejects conflicting and escape-equivalent member names", () => {
  for (const input of [
    '{"status":"denied","status":"committed"}',
    '{"applied":{"member":"B", "member" : "A"}}',
    String.raw`[{"id":1,"\u0069d":2}]`,
    '{"__proto__":null,"__proto__":null}',
  ]) {
    expect(() => parseEvidenceJson(input)).toThrow("Ambiguous JSON member");
    expect(argumentsObject(input)).toBeUndefined();
  }
});

test("evidence JSON allows independent records and quoted punctuation", () => {
  const record = { 'id": { ': 'string", "{ }":', name: "\\", "": [null] };
  const source = JSON.stringify({ data: [record, record] }, null, 2);
  expect(parseEvidenceJson(source)).toEqual(JSON.parse(source));
  expect(() => parseEvidenceJson('{"name":')).toThrow();
});
