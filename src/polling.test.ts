import { describe, expect, test } from "bun:test";
import {
  ZeroLeaksAbortError,
  ZeroLeaksError,
  ZeroLeaksScanError,
  ZeroLeaksTimeoutError,
} from "./errors";
import { isTransientError, retryDelayMs } from "./polling";

const response = (status: number, retryAfterMs?: number): ZeroLeaksError =>
  new ZeroLeaksError("failed", { retryAfterMs, status });

describe("isTransientError", () => {
  test.each([
    ["a network failure", new ZeroLeaksError("x", { code: "NETWORK_ERROR" })],
    [
      "one request's timeout",
      new ZeroLeaksTimeoutError(undefined, undefined, "request"),
    ],
    ["429", response(429)],
    ["500", response(500)],
    ["503", response(503)],
  ])("retries %s", (_label, error) => {
    expect(isTransientError(error)).toBe(true);
  });

  test.each([
    ["the overall timeout", new ZeroLeaksTimeoutError("Timed out waiting")],
    ["an abort", new ZeroLeaksAbortError()],
    ["a failed scan", new ZeroLeaksScanError("scan_1", "failed")],
    ["400", response(400)],
    ["401", response(401)],
    ["404", response(404)],
    ["409", response(409)],
    ["a non-SDK error", new TypeError("boom")],
  ])("does not retry %s", (_label, error) => {
    expect(isTransientError(error)).toBe(false);
  });
});

describe("retryDelayMs", () => {
  test("doubles from the base delay up to the cap", () => {
    const retry = { baseDelayMs: 500, maxDelayMs: 4000 };
    const delays = [1, 2, 3, 4, 5, 6].map((failures) =>
      retryDelayMs(response(503), failures, retry)
    );
    expect(delays).toEqual([500, 1000, 2000, 4000, 4000, 4000]);
  });

  test("waits at least as long as Retry-After asks", () => {
    expect(retryDelayMs(response(429, 12_000), 1, { baseDelayMs: 500 })).toBe(
      12_000
    );
    expect(retryDelayMs(response(429, 100), 3, { baseDelayMs: 500 })).toBe(
      2000
    );
  });
});
