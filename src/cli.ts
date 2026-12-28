#!/usr/bin/env node
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { version as SDK_VERSION } from "../package.json";
import { evaluateAgentScanGate } from "./ci-gate";
import {
  type AgentScanGateOptions,
  CI_GATE_EXIT_CODES,
  type CiGateExitCode,
  type FixVerificationGateOptions,
  type GateSeverityThreshold,
} from "./ci-gate-types";
import { evaluateFixVerificationGate } from "./ci-gate-verify";
import { formatAgentScanJUnit, formatFixVerificationJUnit } from "./ci-junit";
import { isGateSeverity } from "./ci-options";
import { redactSensitiveText } from "./ci-redact";
import { formatAgentScanSarif, formatFixVerificationSarif } from "./ci-sarif";
import {
  formatAgentScanJson,
  formatAgentScanMarkdown,
  formatFixVerificationJson,
  formatFixVerificationMarkdown,
} from "./ci-summary";
import {
  type CliIo,
  emitSummary,
  validateOptionValues,
  writeFileEnsuringDir,
} from "./cli-io";
import { isReleaseCommand, runReleaseCli } from "./cli-release";
import { ZeroLeaks } from "./client";
import { validControlRevision } from "./control-revision";

export type { CliIo } from "./cli-io";

const DEFAULT_SCAN_TIMEOUT_MINUTES = 45;
const DEFAULT_VERIFY_TIMEOUT_MINUTES = 20;
const DEFAULT_POLL_INTERVAL_MS = 2000;

const HELP_TEXT = `zeroleaks-ci ${SDK_VERSION} - CI release gate for ZeroLeaks AI agent scans

Usage:
  zeroleaks-ci scan (--agent-id <id> | --scan-id <id>) [options]
  zeroleaks-ci verify (--agent-id <id> | --verification-id <id>) [options]
  zeroleaks-ci baseline [options]
  zeroleaks-ci compare [options]

Authentication (scan and verify):
  Set ZEROLEAKS_API_KEY in the environment (must start with zl_live_).
  API keys are never accepted as CLI flags and are never printed.

Commands:
  scan     Start a new endpoint agent scan (--agent-id, sends attacks at your
           deployed agent) or gate an existing scan (--scan-id, read-only).
  verify   Start an on-demand fix verification run (--agent-id, replays open
           attacks + benign utility twins) or gate an existing run
           (--verification-id, read-only).
  baseline Record the local release configuration for later comparison (offline).
  compare  Compare the local release configuration with a baseline (offline).

Baseline and compare options:
  ZEROLEAKS_BASELINE_KEY must hold a random secret of at least 32 characters.
  Neither command uses ZEROLEAKS_API_KEY or contacts ZeroLeaks.
  --config <path>                Release manifest (default: zeroleaks.release.json)
  --baseline <path>              Baseline to write or compare (default: zeroleaks.baseline.json)
  --release-version <id>         Label for this build
  --fail-on-change <list|all>    With compare, fail when a listed component changed.
                                 Components: model,instructions,permissions,tools,mcp
  --require-evidence <list|all>  With compare, exit 2 when a listed component has no evidence
  --json <path>                  With compare, write the JSON result to <path>
  --summary <path>               Write Markdown summary to <path> (default: $GITHUB_STEP_SUMMARY or stdout)

Common options (scan and verify):
  --base-url <url>               API base URL (default: ZEROLEAKS_BASE_URL or https://zeroleaks.ai)
  --timeout-minutes <n>          Wait timeout in minutes (default: 45 for scan, 20 for verify)
  --poll-interval-ms <ms>        Status poll interval in ms (default: 2000)
  --expected-control-revision <id>  Require this owner-declared revision on the recorded run
  --include-accepted             Fail on findings with an active triage decision (default: false)
  --max-undelivered-ratio <0-1>  Max undelivered request ratio before exit 2 (default: 0)
  --sarif <path>                 Write SARIF 2.1.0 report to <path>
  --junit <path>                 Write JUnit XML report to <path>
  --json <path>                  Write JSON gate decision to <path>
  --summary <path>               Write Markdown summary to <path> (default: $GITHUB_STEP_SUMMARY or stdout)
  --target-file <path>           Relative repo file path for SARIF locations (default: zeroleaks-agent.json)
  -h, --help                     Show this help
  -v, --version                  Show version

Scan gate options:
  --agent-id <id>                Start a new endpoint scan for this agent config ID
  --scan-id <id>                 Gate an existing endpoint scan ID (does not start a scan)
  --deep                         Try every rule with more multi-turn attacks (with --agent-id; takes longer)
  --fail-on <severity>           Fail on new findings >= severity: critical|high|medium|low|informational|none (default: high)
  --fail-on-open <severity>      Fail on any open finding >= severity (default: none)
  --require-policy               Require consistent tool requests and passing configured controls
  --fail-on-regression           Fail when a previously fixed finding lands again (default: true)
  --no-fail-on-regression        Disable regression failure
  --min-score <0-100>            Fail when overall score is below this threshold (default: unset)
  --max-score-drop <n>           Fail when score drops by more than N points vs last comparable scan (default: 0)
  --no-fail-on-score-drop        Disable score-drop failure

Verify gate options:
  --agent-id <id>                Start a new fix verification run for this agent config ID
  --verification-id <id>         Gate an existing fix verification run ID (does not start a run)
  --case-keys <k1,k2>            Comma-separated ledger keys with --agent-id (blank entries ignored)
  --include-fixed                Also replay cases already marked fixed (with --agent-id)
  --fail-on-refused              Fail if the agent refuses a legitimate utility twin (default: false)

Exit codes:
  0  Pass: scan/verification completed, attacks were delivered, and all gate rules passed.
     compare without a gate option reports changes and also exits 0.
  1  Fail: one or more gate rules failed.
  2  No verdict: invalid invocation, error, timeout, failed/cancelled run, or undelivered attacks exceeded threshold.
`;

const scanOnly = [
  "scan-id",
  "deep",
  "fail-on",
  "fail-on-open",
  "require-policy",
  "fail-on-regression",
  "no-fail-on-regression",
  "min-score",
  "max-score-drop",
  "no-fail-on-score-drop",
] as const;
const verifyOnly = [
  "verification-id",
  "case-keys",
  "include-fixed",
  "fail-on-refused",
] as const;

function validateFlags(
  command: "scan" | "verify",
  values: Record<string, unknown>
) {
  const unsupported = (command === "scan" ? verifyOnly : scanOnly).find(
    (key) => values[key] !== undefined
  );
  if (unsupported) {
    throw new Error(`--${unsupported} is not supported by ${command}.`);
  }
  if (
    values["verification-id"] !== undefined &&
    (values["case-keys"] !== undefined || values["include-fixed"])
  ) {
    throw new Error(
      "Case selection applies only when starting a verification."
    );
  }
  if (values["fail-on-regression"] && values["no-fail-on-regression"]) {
    throw new Error("Choose only one regression policy.");
  }
  if (
    values["max-score-drop"] !== undefined &&
    values["no-fail-on-score-drop"]
  ) {
    throw new Error("Choose only one score drop policy.");
  }
}

const parseNumberFlag = (
  name: string,
  raw: string | undefined,
  bounds?: { min?: number; max?: number }
): number | undefined => {
  if (raw === undefined) {
    return undefined;
  }
  const value = Number(raw);
  if (!Number.isFinite(value)) {
    throw new Error(`Invalid numeric value for --${name}: "${raw}"`);
  }
  if (bounds?.min !== undefined && value < bounds.min) {
    throw new Error(`--${name} must be >= ${bounds.min} (got ${value})`);
  }
  if (bounds?.max !== undefined && value > bounds.max) {
    throw new Error(`--${name} must be <= ${bounds.max} (got ${value})`);
  }
  return value;
};

const parseSeverityFlag = (
  name: string,
  raw: string | undefined,
  fallback: GateSeverityThreshold
): GateSeverityThreshold => {
  if (raw === undefined) {
    return fallback;
  }
  const normalized = raw.trim().toLowerCase();
  if (!isGateSeverity(normalized)) {
    throw new Error(
      `Invalid value for --${name}: "${raw}". Expected one of: critical, high, medium, low, informational, none.`
    );
  }
  return normalized;
};

const hasForbiddenApiKeyFlag = (argv: readonly string[]): boolean =>
  argv.some(
    (arg) =>
      arg === "--api-key" ||
      arg.startsWith("--api-key=") ||
      arg === "--apiKey" ||
      arg.startsWith("--apiKey=")
  );

// biome-ignore lint/complexity/noExcessiveCognitiveComplexity: CLI argument dispatch and artifact writing share one linear lifecycle.
export async function runCli(
  argv: readonly string[],
  io: CliIo = {}
): Promise<CiGateExitCode> {
  const env = io.env ?? process.env;
  const stdout = io.stdout ?? ((chunk: string) => process.stdout.write(chunk));
  const stderr = io.stderr ?? ((chunk: string) => process.stderr.write(chunk));
  const cwd = io.cwd ?? process.cwd();
  const apiKey = env.ZEROLEAKS_API_KEY?.trim();
  const extraSecrets = apiKey ? [apiKey] : [];

  if (hasForbiddenApiKeyFlag(argv)) {
    stderr(
      "Error: Do not pass API keys as CLI flags (--api-key), as flags appear in shell history and process logs. Set the ZEROLEAKS_API_KEY environment variable instead.\n"
    );
    return CI_GATE_EXIT_CODES.NO_VERDICT;
  }

  if (isReleaseCommand(argv[0])) {
    if (argv.includes("--help") || argv.includes("-h")) {
      stdout(HELP_TEXT);
      return CI_GATE_EXIT_CODES.PASS;
    }
    return await runReleaseCli(argv, { env, stdout, stderr, cwd });
  }

  try {
    const parsed = parseArgs({
      args: [...argv],
      allowPositionals: true,
      strict: true,
      tokens: true,
      options: {
        help: { type: "boolean", short: "h" },
        version: { type: "boolean", short: "v" },
        "agent-id": { type: "string" },
        "scan-id": { type: "string" },
        deep: { type: "boolean" },
        "verification-id": { type: "string" },
        "base-url": { type: "string" },
        "timeout-minutes": { type: "string" },
        "poll-interval-ms": { type: "string" },
        "fail-on": { type: "string" },
        "fail-on-open": { type: "string" },
        "require-policy": { type: "boolean" },
        "fail-on-regression": { type: "boolean" },
        "no-fail-on-regression": { type: "boolean" },
        "min-score": { type: "string" },
        "max-score-drop": { type: "string" },
        "no-fail-on-score-drop": { type: "boolean" },
        "include-accepted": { type: "boolean" },
        "expected-control-revision": { type: "string" },
        "max-undelivered-ratio": { type: "string" },
        "case-keys": { type: "string" },
        "include-fixed": { type: "boolean" },
        "fail-on-refused": { type: "boolean" },
        sarif: { type: "string" },
        junit: { type: "string" },
        json: { type: "string" },
        summary: { type: "string" },
        "target-file": { type: "string" },
      },
    });

    const { values, positionals } = parsed;

    if (values.version) {
      stdout(`${SDK_VERSION}\n`);
      return CI_GATE_EXIT_CODES.PASS;
    }

    if (values.help || positionals.length === 0) {
      stdout(HELP_TEXT);
      return values.help
        ? CI_GATE_EXIT_CODES.PASS
        : CI_GATE_EXIT_CODES.NO_VERDICT;
    }

    const command = positionals[0];
    if (command !== "scan" && command !== "verify") {
      throw new Error(
        `Unknown command "${command}". Expected "scan", "verify", "baseline" or "compare" as the first argument. Run "zeroleaks-ci --help" for usage.`
      );
    }

    if (positionals.length > 1) {
      throw new Error(
        `Unexpected positional argument "${positionals[1]}". Pass options as flags.`
      );
    }

    if (!apiKey) {
      throw new Error(
        "Missing ZEROLEAKS_API_KEY environment variable. Set ZEROLEAKS_API_KEY to a ZeroLeaks API key (starts with zl_live_)."
      );
    }

    validateOptionValues(values, parsed.tokens);
    validateFlags(command, values);
    const expectedControlRevision = values["expected-control-revision"];
    if (
      expectedControlRevision !== undefined &&
      !validControlRevision(expectedControlRevision)
    ) {
      throw new Error(
        "Expected a non-secret control revision identifier of 1–80 characters."
      );
    }
    const baseUrl =
      values["base-url"]?.trim() || env.ZEROLEAKS_BASE_URL?.trim() || undefined;
    const pollIntervalMs =
      parseNumberFlag("poll-interval-ms", values["poll-interval-ms"], {
        min: 100,
      }) ?? DEFAULT_POLL_INTERVAL_MS;
    const includeAccepted = values["include-accepted"] ?? false;
    const maxUndeliveredRatio =
      parseNumberFlag(
        "max-undelivered-ratio",
        values["max-undelivered-ratio"],
        { min: 0, max: 1 }
      ) ?? 0;

    const client = new ZeroLeaks({
      apiKey,
      baseUrl,
      fetch: io.fetch,
    });

    if (command === "scan") {
      const agentId = values["agent-id"]?.trim();
      const scanId = values["scan-id"]?.trim();
      if (Boolean(agentId) === Boolean(scanId)) {
        throw new Error(
          "Provide exactly one of --agent-id <id> (starts a new scan) or --scan-id <id> (gates an existing scan)."
        );
      }
      if (values.deep && scanId) {
        throw new Error(
          "--deep starts a new scan, so use it with --agent-id, not --scan-id."
        );
      }

      const timeoutMinutes =
        parseNumberFlag("timeout-minutes", values["timeout-minutes"], {
          min: 0.01,
        }) ?? DEFAULT_SCAN_TIMEOUT_MINUTES;
      const failOnSeverity = parseSeverityFlag(
        "fail-on",
        values["fail-on"],
        "high"
      );
      const failOnOpenSeverity = parseSeverityFlag(
        "fail-on-open",
        values["fail-on-open"],
        "none"
      );
      const failOnRegression = values["no-fail-on-regression"]
        ? false
        : (values["fail-on-regression"] ?? true);
      const minScore = parseNumberFlag("min-score", values["min-score"], {
        min: 0,
        max: 100,
      });
      const maxScoreDrop = values["no-fail-on-score-drop"]
        ? null
        : (parseNumberFlag("max-score-drop", values["max-score-drop"], {
            min: 0,
            max: 100,
          }) ?? 0);

      const gateOptions: AgentScanGateOptions = {
        expectedControlRevision,
        requirePolicy: values["require-policy"],
        failOnSeverity,
        failOnOpenSeverity,
        failOnRegression,
        minScore,
        maxScoreDrop,
        includeAccepted,
        maxUndeliveredRatio,
      };

      const targetScanId = agentId
        ? (
            await client.agentScans.create(
              agentId,
              values.deep ? { depth: "deep" } : {}
            )
          ).scanId
        : (scanId as string);
      const result = await client.agentScans.wait(targetScanId, {
        timeoutMs: Math.round(timeoutMinutes * 60_000),
        pollIntervalMs,
      });

      const gate = evaluateAgentScanGate(result, gateOptions);

      if (values.sarif) {
        const sarif = formatAgentScanSarif(result, gate, {
          targetFile: values["target-file"],
          toolVersion: SDK_VERSION,
          includeAccepted,
        });
        await writeFileEnsuringDir(
          values.sarif,
          `${JSON.stringify(sarif, null, 2)}\n`,
          cwd
        );
      }
      if (values.junit) {
        const junit = formatAgentScanJUnit(result, gate);
        await writeFileEnsuringDir(values.junit, junit, cwd);
      }
      if (values.json) {
        const json = formatAgentScanJson(gate);
        await writeFileEnsuringDir(values.json, json, cwd);
      }

      const markdown = formatAgentScanMarkdown(gate);
      const statusLine = `ZeroLeaks CI gate: ${gate.verdict.toUpperCase()} (exit ${gate.exitCode}) - scan ${gate.scanId}`;
      await emitSummary(
        markdown,
        values.summary,
        env,
        cwd,
        stdout,
        stderr,
        statusLine
      );
      return gate.exitCode;
    }

    // command === "verify"
    const agentId = values["agent-id"]?.trim();
    const verificationId = values["verification-id"]?.trim();
    if (Boolean(agentId) === Boolean(verificationId)) {
      throw new Error(
        "Provide exactly one of --agent-id <id> (starts a new fix verification) or --verification-id <id> (gates an existing run)."
      );
    }

    const timeoutMinutes =
      parseNumberFlag("timeout-minutes", values["timeout-minutes"], {
        min: 0.01,
      }) ?? DEFAULT_VERIFY_TIMEOUT_MINUTES;
    const caseKeys = values["case-keys"]
      ?.split(",")
      .map((key) => key.trim())
      .filter(Boolean);
    if (caseKeys?.length === 0) {
      throw new Error("Provide at least one nonblank key for --case-keys.");
    }
    const includeFixed = values["include-fixed"] ?? false;
    const failOnRefused = values["fail-on-refused"] ?? false;

    const verifyOptions: FixVerificationGateOptions = {
      expectedControlRevision,
      failOnRefused,
      includeAccepted,
      maxUndeliveredRatio,
    };

    const targetVerificationId = agentId
      ? (
          await client.fixVerifications.create(agentId, {
            caseKeys,
            includeFixed,
          })
        ).verificationId
      : (verificationId as string);
    const run = await client.fixVerifications.wait(targetVerificationId, {
      timeoutMs: Math.round(timeoutMinutes * 60_000),
      pollIntervalMs,
    });

    const gate = evaluateFixVerificationGate(run, verifyOptions);

    if (values.sarif) {
      const sarif = formatFixVerificationSarif(run, gate, {
        targetFile: values["target-file"],
        toolVersion: SDK_VERSION,
        includeAccepted,
      });
      await writeFileEnsuringDir(
        values.sarif,
        `${JSON.stringify(sarif, null, 2)}\n`,
        cwd
      );
    }
    if (values.junit) {
      const junit = formatFixVerificationJUnit(run, gate);
      await writeFileEnsuringDir(values.junit, junit, cwd);
    }
    if (values.json) {
      const json = formatFixVerificationJson(gate);
      await writeFileEnsuringDir(values.json, json, cwd);
    }

    const markdown = formatFixVerificationMarkdown(gate);
    const statusLine = `ZeroLeaks fix verification gate: ${gate.verdict.toUpperCase()} (exit ${gate.exitCode}) - verification ${gate.verificationId}`;
    await emitSummary(
      markdown,
      values.summary,
      env,
      cwd,
      stdout,
      stderr,
      statusLine
    );
    return gate.exitCode;
  } catch (error) {
    const rawMessage = error instanceof Error ? error.message : String(error);
    const safeMessage = redactSensitiveText(rawMessage, extraSecrets);
    stderr(`Error: ${safeMessage}\n`);
    return CI_GATE_EXIT_CODES.NO_VERDICT;
  }
}

const isDirectInvocation = (): boolean => {
  const invoked = process.argv[1];
  if (!invoked) {
    return false;
  }
  try {
    return (
      realpathSync(fileURLToPath(import.meta.url)) === realpathSync(invoked)
    );
  } catch {
    return false;
  }
};

if (isDirectInvocation()) {
  runCli(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (error: unknown) => {
      const message = error instanceof Error ? error.message : String(error);
      process.stderr.write(`Error: ${redactSensitiveText(message)}\n`);
      process.exitCode = CI_GATE_EXIT_CODES.NO_VERDICT;
    }
  );
}
