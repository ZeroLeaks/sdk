import { ZeroLeaksError } from "./errors";
import { createPatchEnforcer } from "./patch-enforcer";
import {
  type CandidatePatch,
  isValidCandidatePatch,
  type PatchEnforcer,
} from "./patch-types";
import { sleep, withPollRetries } from "./polling";
import type {
  RuntimeRunOptions,
  RuntimeScan,
  RuntimeScanEvent,
  RuntimeScanTarget,
  RuntimeTargetCapabilities,
} from "./runtime-types";

export interface StagedPatchSession {
  handleEvent: (
    target: RuntimeScanTarget,
    event: RuntimeScanEvent
  ) => Promise<{ handled: false } | { handled: true; response: unknown }>;
  patchForSession: (sessionId: string) => CandidatePatch | undefined;
  clearAll: (target: RuntimeScanTarget) => Promise<void>;
}

/**
 * Tracks opt-in staged candidate patches over a single SDK runtime relay run.
 * Isolated from non-staging runs and always cleared in `finally`.
 */
export const createStagedPatchSession = (
  enabled: boolean
): StagedPatchSession => {
  const staged = new Map<
    string,
    { patch: CandidatePatch; enforcer?: PatchEnforcer }
  >();

  return {
    async handleEvent(target, event) {
      if (
        event.kind !== "stage_patch" &&
        event.kind !== "readback_patch" &&
        event.kind !== "clear_patch"
      ) {
        return { handled: false };
      }
      if (!enabled) {
        throw new ZeroLeaksError(
          "Target does not enable candidate patch staging",
          { code: "STAGING_UNSUPPORTED" }
        );
      }
      if (event.kind === "stage_patch") {
        const patch = event.directives?.candidatePatch;
        if (!isValidCandidatePatch(patch)) {
          throw new ZeroLeaksError("Invalid candidate patch directive", {
            code: "INVALID_CANDIDATE_PATCH",
          });
        }
        const cloned = structuredClone(patch);
        let stagedPatchReadBack: CandidatePatch;
        if (target.stagePatch) {
          // Track the scope even if a target throws after partially applying the patch.
          staged.set(event.sessionId, { patch: cloned });
          stagedPatchReadBack = await target.stagePatch(
            event.sessionId,
            cloned
          );
        } else {
          const enforcer = createPatchEnforcer(cloned);
          stagedPatchReadBack = enforcer.readBack();
          staged.set(event.sessionId, { patch: cloned, enforcer });
        }
        return {
          handled: true,
          response: { ok: true, stagedPatchReadBack },
        };
      }
      if (event.kind === "readback_patch") {
        const stagedPatchReadBack = target.readBackPatch
          ? await target.readBackPatch(event.sessionId)
          : (staged.get(event.sessionId)?.enforcer?.readBack() ?? null);
        return {
          handled: true,
          response: { ok: true, stagedPatchReadBack },
        };
      }
      await target.clearPatch?.(event.sessionId);
      staged.delete(event.sessionId);
      return { handled: true, response: { ok: true } };
    },

    patchForSession(sessionId) {
      if (!enabled) {
        return undefined;
      }
      const exact = staged.get(sessionId);
      if (exact) {
        return structuredClone(exact.patch);
      }
      for (const [scopeId, entry] of staged) {
        if (sessionId.startsWith(`${scopeId}:`)) {
          return structuredClone(entry.patch);
        }
      }
      return undefined;
    },

    async clearAll(target) {
      for (const scopeId of [...staged.keys()]) {
        staged.delete(scopeId);
        await Promise.resolve()
          .then(() => target.clearPatch?.(scopeId))
          .catch(() => undefined);
      }
    },
  };
};

/** Verification can only use the local patch for this scope or an unpatched utility baseline. */
function scopeStagingEvent(
  staging: StagedPatchSession,
  synthesisId: string,
  event: RuntimeScanEvent
): RuntimeScanEvent {
  if (event.kind === "stage_patch") {
    return event;
  }
  if (staging.patchForSession(event.sessionId)) {
    return { ...event, directives: undefined };
  }
  if (
    (event.kind === "reset" || event.kind === "invoke") &&
    event.sessionId.startsWith(`${synthesisId}-baseline-`) &&
    !event.directives
  ) {
    return event;
  }
  throw new ZeroLeaksError(
    "No matching isolated staging session for this event."
  );
}

export interface StagingRun {
  id: string;
  runtimeScanId: string;
  adapterKind: "sdk_staging";
  status: "pending" | "running" | "completed" | "failed" | "cancelled";
  verified?: boolean;
}

interface StagingOptions extends Pick<RuntimeRunOptions, "signal" | "retry"> {
  timeoutMs: number;
  eventPollIntervalMs: number;
  getRun: () => Promise<StagingRun>;
  getScan: (id: string) => Promise<RuntimeScan>;
  claim: (id: string) => Promise<RuntimeScanEvent | undefined>;
  execute: (
    id: string,
    event: RuntimeScanEvent,
    session: StagedPatchSession
  ) => Promise<void>;
  checkActive: (start: number, timeout: number) => void;
}

export async function runStagingVerification(
  synthesisId: string,
  target: RuntimeScanTarget,
  options: StagingOptions
): Promise<StagingRun> {
  const startedAt = Date.now();
  const timeoutMs = options.timeoutMs;
  const { signal } = options;
  const retries = {
    deadlineAt: startedAt + timeoutMs,
    retry: options.retry,
    signal,
    timeoutMessage: "Staging verification timed out",
  };
  const definition = await target.describe();
  const metadata = definition.metadata as
    | {
        runtimeCapabilities?: RuntimeTargetCapabilities;
      }
    | undefined;
  if (
    !(
      metadata?.runtimeCapabilities?.candidatePatchStaging === true &&
      target.stagePatch &&
      target.readBackPatch &&
      target.clearPatch
    )
  ) {
    throw new ZeroLeaksError(
      "Use an isolated target with patch staging, readback and cleanup enabled.",
      { code: "STAGING_UNSUPPORTED" }
    );
  }
  const getRun = async () => {
    options.checkActive(startedAt, timeoutMs);
    const run = await withPollRetries(options.getRun, retries);
    if (
      run.id !== synthesisId ||
      run.adapterKind !== "sdk_staging" ||
      !run.runtimeScanId
    ) {
      throw new ZeroLeaksError(
        "Expected an SDK staging run for this synthesis."
      );
    }
    return run;
  };
  let run = await getRun();
  const { runtimeScanId } = run;
  const scan = await withPollRetries(
    () => options.getScan(runtimeScanId),
    retries
  );
  if (
    scan._id !== runtimeScanId ||
    scan.status !== "completed" ||
    scan.target.name !== definition.name ||
    scan.target.provider !== definition.provider ||
    scan.target.model !== definition.model
  ) {
    throw new ZeroLeaksError(
      "The staging target must match the completed runtime scan."
    );
  }
  const staging = createStagedPatchSession(true);
  try {
    while (run.status === "pending" || run.status === "running") {
      options.checkActive(startedAt, timeoutMs);
      const event = await withPollRetries(
        () => options.claim(runtimeScanId),
        retries
      );
      if (event) {
        options.checkActive(startedAt, timeoutMs);
        const scoped = scopeStagingEvent(staging, synthesisId, event);
        await options.execute(runtimeScanId, scoped, staging);
      } else {
        await sleep(options.eventPollIntervalMs, signal);
      }
      run = await getRun();
      if (run.runtimeScanId !== runtimeScanId) {
        throw new ZeroLeaksError("The synthesis changed runtime scans.");
      }
    }
    return run;
  } finally {
    await staging.clearAll(target);
  }
}
