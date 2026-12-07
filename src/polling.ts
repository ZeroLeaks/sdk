import {
  ZeroLeaksAbortError,
  ZeroLeaksError,
  ZeroLeaksTimeoutError,
} from "./errors";

const DEFAULT_POLL_INTERVAL_MS = 2000;
const DEFAULT_WAIT_TIMEOUT_MS = 30 * 60 * 1000;
const DEFAULT_MAX_CONSECUTIVE_FAILURES = 8;
const DEFAULT_RETRY_BASE_DELAY_MS = 500;
const DEFAULT_RETRY_MAX_DELAY_MS = 30_000;
const TERMINAL_STATUSES = new Set([
  "completed",
  "failed",
  "cancelled",
  "canceled",
]);

/**
 * How `wait()` and `run()` ride out transient failures of a status poll.
 * Only reads and the runtime event claim are retried; a request that creates
 * or changes something is sent once.
 */
export interface RetryOptions {
  /**
   * Failures in a row before the last error is thrown. A successful poll
   * resets the count. `1` disables retries. Default 8.
   */
  maxConsecutiveFailures?: number;
  /** Delay before the first retry; it doubles on each further failure. Default 500. */
  baseDelayMs?: number;
  /** Upper bound for one backoff delay. A longer `Retry-After` is still honoured. Default 30000. */
  maxDelayMs?: number;
}

interface PollRetryContext {
  /** When the caller's overall timeout ends, as epoch milliseconds. */
  deadlineAt?: number;
  retry?: RetryOptions;
  signal?: AbortSignal;
  /** Message for the overall timeout when a retry would outlast it. */
  timeoutMessage: string;
}

export const isTerminalStatus = (status: string): boolean =>
  TERMINAL_STATUSES.has(status);

export const sleep = async (durationMs: number, signal?: AbortSignal) => {
  await new Promise<void>((resolve, reject) => {
    const complete = () => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    };
    const timeout = setTimeout(complete, durationMs);
    const onAbort = () => {
      clearTimeout(timeout);
      signal?.removeEventListener("abort", onAbort);
      reject(new ZeroLeaksAbortError(undefined, signal?.reason));
    };

    if (signal?.aborted) {
      onAbort();
      return;
    }
    signal?.addEventListener("abort", onAbort, { once: true });
  });
};

/**
 * Network failures, one request running past its own timeout, rate limits and
 * server errors pass. Aborts, the overall timeout and every other response
 * (400, 401, 403, 404, 409) do not: repeating those cannot succeed.
 */
export const isTransientError = (error: unknown): error is ZeroLeaksError => {
  if (
    !(error instanceof ZeroLeaksError) ||
    error instanceof ZeroLeaksAbortError
  ) {
    return false;
  }
  if (error instanceof ZeroLeaksTimeoutError) {
    return error.scope === "request";
  }
  if (error.code === "NETWORK_ERROR") {
    return true;
  }
  return error.status === 429 || (error.status ?? 0) >= 500;
};

/** The wait before retry number `failures`: capped exponential backoff, or the server's `Retry-After` when that is longer. */
export const retryDelayMs = (
  error: ZeroLeaksError,
  failures: number,
  retry: RetryOptions = {}
): number => {
  const base = Math.max(0, retry.baseDelayMs ?? DEFAULT_RETRY_BASE_DELAY_MS);
  const cap = Math.max(base, retry.maxDelayMs ?? DEFAULT_RETRY_MAX_DELAY_MS);
  const backoff = Math.min(cap, base * 2 ** Math.max(0, failures - 1));
  return Math.max(backoff, error.retryAfterMs ?? 0);
};

/**
 * Runs one idempotent request, retrying transient failures with backoff.
 * Throws the last error once the failure budget is spent, an abort error if
 * the signal fires during a backoff, and the overall timeout if the next
 * retry would start after the caller's deadline.
 */
export const withPollRetries = async <T>(
  request: () => Promise<T>,
  context: PollRetryContext
): Promise<T> => {
  const budget = Math.max(
    1,
    Math.floor(
      context.retry?.maxConsecutiveFailures ?? DEFAULT_MAX_CONSECUTIVE_FAILURES
    )
  );
  let failures = 0;

  while (true) {
    try {
      return await request();
    } catch (error) {
      failures += 1;
      if (!isTransientError(error) || failures >= budget) {
        throw error;
      }
      const delayMs = retryDelayMs(error, failures, context.retry);
      if (
        context.deadlineAt !== undefined &&
        Date.now() + delayMs >= context.deadlineAt
      ) {
        throw new ZeroLeaksTimeoutError(context.timeoutMessage, error);
      }
      await sleep(delayMs, context.signal);
    }
  }
};

interface PollOptions<T> {
  onPoll?: (value: T) => void | Promise<void>;
  pollIntervalMs?: number;
  retry?: RetryOptions;
  signal?: AbortSignal;
  timeoutMs?: number;
}

export const waitForScan = async <T>(
  getResult: () => Promise<T>,
  getStatus: (result: T) => string,
  timeoutMessage: string,
  options: PollOptions<T>
): Promise<T> => {
  const startedAt = Date.now();
  const timeoutMs = options.timeoutMs ?? DEFAULT_WAIT_TIMEOUT_MS;
  const pollIntervalMs = options.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;

  while (true) {
    const result = await withPollRetries(getResult, {
      deadlineAt: startedAt + timeoutMs,
      retry: options.retry,
      signal: options.signal,
      timeoutMessage,
    });
    await options.onPoll?.(result);
    if (isTerminalStatus(getStatus(result))) {
      return result;
    }
    if (Date.now() - startedAt >= timeoutMs) {
      throw new ZeroLeaksTimeoutError(timeoutMessage);
    }
    await sleep(pollIntervalMs, options.signal);
  }
};
