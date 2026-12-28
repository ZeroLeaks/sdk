import type {
  AgentScanGateOptions,
  FixVerificationGateOptions,
  GateSeverityThreshold,
} from "./ci-gate-types";
import type { RuntimeScanGateOptions } from "./runtime-gate";
import { isRuntimeRelease } from "./runtime-release";

const thresholds = new Set<GateSeverityThreshold>([
  "critical",
  "high",
  "medium",
  "low",
  "informational",
  "none",
]);

export function isGateSeverity(value: unknown): value is GateSeverityThreshold {
  return (
    typeof value === "string" && thresholds.has(value as GateSeverityThreshold)
  );
}

type Check = (value: unknown) => boolean;
type Checks<T> = Record<keyof T, Check>;
const isFlag = (value: unknown) => typeof value === "boolean";
const inRange = (max: number) => (value: unknown) =>
  typeof value === "number" && value >= 0 && value <= max;
const score = inRange(100);
const declaredControl = (value: unknown) => typeof value === "string";

const common = {
  includeAccepted: isFlag,
  maxUndeliveredRatio: inRange(1),
  now: (value: unknown) =>
    typeof value === "number" && Number.isSafeInteger(value) && value >= 0,
};

const scan = {
  ...common,
  failOnSeverity: isGateSeverity,
  failOnOpenSeverity: isGateSeverity,
  failOnRegression: isFlag,
  minScore: score,
  maxScoreDrop: (value: unknown) => value === null || score(value),
  requirePolicy: isFlag,
};

const checks = {
  scan: {
    ...scan,
    expectedControlRevision: declaredControl,
  } satisfies Checks<AgentScanGateOptions>,
  runtime: {
    ...scan,
    expectedRelease: isRuntimeRelease,
    requirePreviousRelease: isFlag,
    workflows: (value: unknown) =>
      value !== null && typeof value === "object" && !Array.isArray(value),
  } satisfies Checks<RuntimeScanGateOptions>,
  verify: {
    ...common,
    expectedControlRevision: declaredControl,
    failOnRefused: isFlag,
  } satisfies Checks<FixVerificationGateOptions>,
};

/** Dynamic CI configuration must meet the same contract as typed callers. */
export function assertGateOptions(
  kind: keyof typeof checks,
  options: unknown
): void {
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw new TypeError(`Expected an options object for the ${kind} gate.`);
  }
  const allowed: Record<string, Check> = checks[kind];
  for (const [name, value] of Object.entries(options)) {
    if (!Object.keys(allowed).includes(name)) {
      throw new TypeError(`Unrecognized option for the ${kind} gate.`);
    }
    if (value !== undefined && !allowed[name](value)) {
      throw new TypeError(`Invalid ${name} for the ${kind} gate.`);
    }
  }
}
