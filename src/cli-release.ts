import { appendFile, readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { parseArgs } from "node:util";
import { CI_GATE_EXIT_CODES, type CiGateExitCode } from "./ci-gate-types";
import { redactSensitiveText } from "./ci-redact";
import {
  type CliIo,
  emitSummary,
  validateOptionValues,
  writeFileEnsuringDir,
} from "./cli-io";
import {
  compareReleases,
  formatReleaseMarkdown,
  type ReleaseComparisonResult,
  releaseStatusLine,
} from "./release-compare";
import {
  captureRelease,
  isBaselineText,
  isMissingFile,
  parseBaseline,
  RELEASE_COMPONENTS,
  type ReleaseComponent,
  type ReleaseSnapshot,
  readBaselineKey,
  serializeBaseline,
} from "./release-config";

type ReleaseIo = Required<Omit<CliIo, "fetch">>;

const DEFAULT_CONFIG = "zeroleaks.release.json";
const DEFAULT_BASELINE = "zeroleaks.baseline.json";
const COMPARE_ONLY = ["fail-on-change", "require-evidence", "json"] as const;

export const isReleaseCommand = (
  value: string | undefined
): value is "baseline" | "compare" =>
  value === "baseline" || value === "compare";

function parseReleaseArgs(argv: readonly string[]) {
  const { values, positionals, tokens } = parseArgs({
    args: [...argv],
    allowPositionals: true,
    strict: true,
    tokens: true,
    options: {
      config: { type: "string" },
      baseline: { type: "string" },
      "release-version": { type: "string" },
      "fail-on-change": { type: "string" },
      "require-evidence": { type: "string" },
      json: { type: "string" },
      summary: { type: "string" },
    },
  });
  if (positionals.length > 1) {
    throw new Error("Unexpected positional argument. Pass options as flags.");
  }
  validateOptionValues(values, tokens);
  const unsupported =
    positionals[0] === "baseline"
      ? COMPARE_ONLY.find((name) => values[name] !== undefined)
      : undefined;
  if (unsupported) {
    throw new Error(`--${unsupported} is not supported by baseline.`);
  }
  return values;
}

function parseComponents(
  flag: string,
  raw: string | undefined
): ReleaseComponent[] {
  if (raw === undefined) {
    return [];
  }
  const names = raw.split(",").map((name) => name.trim());
  if (names.length === 1 && names[0] === "all") {
    return [...RELEASE_COMPONENTS];
  }
  const known = RELEASE_COMPONENTS.filter((name) => names.includes(name));
  if (known.length !== names.length) {
    throw new Error(
      `--${flag} takes "all" or a comma-separated list without repeats: ${RELEASE_COMPONENTS.join(", ")}.`
    );
  }
  return known;
}

async function readOptional(path: string): Promise<string | null> {
  try {
    return await readFile(path, "utf8");
  } catch (error) {
    if (isMissingFile(error)) {
      return null;
    }
    throw new Error("The baseline path could not be read.");
  }
}

async function recordBaseline(
  snapshot: ReleaseSnapshot,
  path: string,
  key: string,
  summary: string | undefined,
  io: ReleaseIo
): Promise<CiGateExitCode> {
  const undeclared: string[] = [];
  const recorded: string[] = [];
  for (const component of RELEASE_COMPONENTS) {
    const evidence = snapshot.components[component];
    if (evidence.status === "missing") {
      if (evidence.reason === "unreadable") {
        throw new Error(
          `The baseline was not written. ${component}: ${evidence.detail}`
        );
      }
      undeclared.push(`${component}: ${evidence.detail}`);
    } else {
      const count =
        evidence.status === "none" ? 0 : Object.keys(evidence.items).length;
      recorded.push(
        `${component}: ${count === 0 ? "none" : `${count} ${count === 1 ? "item" : "items"}`}`
      );
    }
  }
  const existing = await readOptional(resolve(io.cwd, path));
  if (existing !== null && !isBaselineText(existing)) {
    throw new Error(
      "The --baseline path holds a file that is not a baseline. It was left as it was."
    );
  }
  await writeFileEnsuringDir(path, serializeBaseline(snapshot, key), io.cwd);
  const lines = [
    "## ZeroLeaks release baseline recorded",
    "",
    ...recorded.map((line) => `- ${line}`),
    ...undeclared.map((line) => `- No evidence for ${line}`),
    "",
    "Review and commit the baseline. Recording it does not test the release.",
  ];
  await emitSummary(
    `${lines.join("\n")}\n`,
    summary,
    io.env,
    io.cwd,
    io.stdout,
    io.stderr,
    "ZeroLeaks release baseline recorded"
  );
  return CI_GATE_EXIT_CODES.PASS;
}

/** Lets a later workflow step decide whether to start a scan. */
async function writeGithubOutput(
  result: ReleaseComparisonResult,
  io: ReleaseIo
): Promise<void> {
  const path = io.env.GITHUB_OUTPUT?.trim();
  if (!path) {
    return;
  }
  const changed = result.components
    .filter(({ status }) => status === "changed")
    .map(({ component }) => component);
  await appendFile(
    resolve(io.cwd, path),
    `changed=${result.changed ?? "unknown"}\nchanged_components=${changed.join(",")}\nverdict=${result.verdict}\n`,
    "utf8"
  );
}

async function reportComparison(
  result: ReleaseComparisonResult,
  json: string | undefined,
  summary: string | undefined,
  io: ReleaseIo
): Promise<CiGateExitCode> {
  if (json) {
    await writeFileEnsuringDir(
      json,
      `${JSON.stringify(result, null, 2)}\n`,
      io.cwd
    );
  }
  // The summary is often on another page, so the job log keeps the reasons.
  const status = [
    releaseStatusLine(result),
    ...result.reasons.map((reason) => `- ${reason}`),
  ].join("\n");
  await emitSummary(
    formatReleaseMarkdown(result),
    summary,
    io.env,
    io.cwd,
    io.stdout,
    io.stderr,
    status
  );
  await writeGithubOutput(result, io);
  return result.exitCode;
}

/** Offline. Neither command reads the API key or contacts ZeroLeaks. */
export async function runReleaseCli(
  argv: readonly string[],
  io: ReleaseIo
): Promise<CiGateExitCode> {
  const secrets = [
    io.env.ZEROLEAKS_API_KEY,
    io.env.ZEROLEAKS_BASELINE_KEY,
  ].filter((value): value is string => Boolean(value?.trim()));
  try {
    const values = parseReleaseArgs(argv);
    const options = {
      failOnChange: parseComponents("fail-on-change", values["fail-on-change"]),
      requireEvidence: parseComponents(
        "require-evidence",
        values["require-evidence"]
      ),
    };
    const key = readBaselineKey(io.env);
    const baselinePath = values.baseline ?? DEFAULT_BASELINE;
    const snapshot = await captureRelease({
      configPath: values.config ?? DEFAULT_CONFIG,
      cwd: io.cwd,
      key,
      version: values["release-version"],
    });
    if (argv[0] === "baseline") {
      return await recordBaseline(
        snapshot,
        baselinePath,
        key,
        values.summary,
        io
      );
    }
    const text = await readOptional(resolve(io.cwd, baselinePath));
    const baseline = text === null ? null : parseBaseline(text, key);
    return await reportComparison(
      compareReleases(baseline, snapshot, options),
      values.json,
      values.summary,
      io
    );
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    io.stderr(`Error: ${redactSensitiveText(message, secrets)}\n`);
    return CI_GATE_EXIT_CODES.NO_VERDICT;
  }
}
