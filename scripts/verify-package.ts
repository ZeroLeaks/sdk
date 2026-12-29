// biome-ignore-all lint/suspicious/noMisplacedAssertion: Release checks assert on isolated consumer behavior.
// Packs the SDK, installs the tarball into a temporary project and checks what
// a consumer gets: both module formats load in Node, and the types resolve
// under NodeNext (ESM and CommonJS) and Bundler resolution. Each fixture also
// carries one deliberate type error, because unresolved declarations turn the
// whole package into `any` and compile anything.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import {
  mkdir,
  mkdtemp,
  readFile,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { writeGuideExamples } from "./guide-examples";

interface PackMetadata {
  filename: string;
  files: { path: string }[];
  name: string;
  version: string;
}

interface ExportTarget {
  default: string;
  types: string;
}

const execute = promisify(execFile);
const directory = resolve(import.meta.dirname, "..");
const temporary = await mkdtemp(join(tmpdir(), "sdk-package-"));
const manifest = JSON.parse(
  await readFile(join(directory, "package.json"), "utf8")
) as {
  bin?: Record<string, string>;
  exports: Record<string, Record<"import" | "require", ExportTarget>>;
  name: string;
  version: string;
};
const LEADING_DOT_SLASH = /^\.\//u;
const TYPE_ERROR = /error TS2322/gu;

const run = async (
  command: string,
  args: string[],
  cwd: string
): Promise<string> => {
  const { stdout } = await execute(command, args, {
    cwd,
    // npm publish --dry-run must still pack and install real test artifacts.
    env: { ...process.env, npm_config_dry_run: "false" },
    timeout: 120_000,
    maxBuffer: 8 * 1024 * 1024,
  });
  return stdout;
};

/** The compiler's output for files that must not compile. */
const compileErrors = async (args: string[], cwd: string): Promise<string> => {
  try {
    await run("node", args, cwd);
  } catch (error) {
    const { stdout, stderr } = error as { stderr?: string; stdout?: string };
    return `${stdout ?? ""}${stderr ?? ""}`;
  }
  return "";
};

const tsc = join(directory, "node_modules/typescript/bin/tsc");
const compilerArgs = (
  resolution: "Bundler" | "NodeNext",
  skipLibCheck: boolean,
  files: string[],
  types = ""
): string[] => [
  tsc,
  "--noEmit",
  "--strict",
  "--skipLibCheck",
  String(skipLibCheck),
  "--target",
  "ES2022",
  "--lib",
  "ES2022,DOM,DOM.Iterable",
  "--types",
  types,
  "--module",
  resolution === "Bundler" ? "ESNext" : "NodeNext",
  "--moduleResolution",
  resolution,
  ...files,
];

// Uses the client, a result type and an error class, so a declaration set that
// resolved only in part still fails to compile.
const rootTypes = `import {
  ZeroLeaks,
  ZeroLeaksScanError,
  evaluateAgentScanGate,
  evaluateRuntimeScanGate,
  evaluateWorkflowGate,
  summarizeRemediationHistory,
  summarizeWorkflowCoverage,
  type RuntimeRelease,
  type RuntimeScan,
  type WorkflowGateInput,
  type RemediationHistory,
  type RemediationHistoryInput,
  formatAgentScanSarif,
  formatAgentScanJUnit,
  formatAgentScanMarkdown,
  type AgentReport,
  type AgentScanGateResult,
  type CompletedAgentScanResult,
  type SarifLog,
  type SkillScanReport,
} from "@zeroleaks/sdk";

const client = new ZeroLeaks({ apiKey: "zl_live_fixture" });
export const gate = async (): Promise<{
  score: number;
  verdict: AgentScanGateResult["verdict"];
  sarif: SarifLog;
  junit: string;
  markdown: string;
}> => {
  const result: CompletedAgentScanResult = await client.agentScans.run("config");
  const report: AgentReport = result.report;
  const evaluated = evaluateAgentScanGate(result, { expectedControlRevision: "guard-2" });
  return {
    score: report.overallScore,
    verdict: evaluated.verdict,
    sarif: formatAgentScanSarif(result, evaluated),
    junit: formatAgentScanJUnit(result, evaluated),
    markdown: formatAgentScanMarkdown(evaluated),
  };
};
export const runtime = (scan: RuntimeScan, release: RuntimeRelease, workflows: WorkflowGateInput) => {
  const workflowCount: number = evaluateWorkflowGate(workflows).decided;
  const gated = evaluateRuntimeScanGate(scan, { expectedRelease: release, workflows, requirePolicy: true });
  const coverage: number = summarizeWorkflowCoverage({
    planned: [workflows],
    observations: workflows.observations,
  }).fullyDecidedShare;
  return { workflowCount, result: gated.verdict, coverage };
};
export const remediation = (history: RemediationHistoryInput): RemediationHistory =>
  summarizeRemediationHistory(history);
export const verdict = (report: SkillScanReport): string => report.verdict;
export const failed = (error: unknown): boolean =>
  error instanceof ZeroLeaksScanError;
`;
const rootTypeError = `import { ZeroLeaks } from "@zeroleaks/sdk";
export const wrong: number = new ZeroLeaks();
`;
const adapterTypes = `import { aiSdk } from "@zeroleaks/sdk/ai-sdk";
import { createOpenAIResponsesTarget } from "@zeroleaks/sdk/openai";
export const adapters = [aiSdk, createOpenAIResponsesTarget];
`;
const adapterTypeError = `import { aiSdk } from "@zeroleaks/sdk/ai-sdk";
import { createOpenAIResponsesTarget } from "@zeroleaks/sdk/openai";
export const wrongAiSdk: number = aiSdk;
export const wrongOpenAi: number = createOpenAIResponsesTarget;
`;

const assertTypeErrors = async (
  label: string,
  args: string[],
  cwd: string,
  expected: number
): Promise<void> => {
  const output = await compileErrors(args, cwd);
  assert.equal(
    output.match(TYPE_ERROR)?.length ?? 0,
    expected,
    `${label}: expected ${expected} TS2322 errors, got:\n${output || "(the files compiled)"}`
  );
};

/** Compile the same guide modules as the source test against the installed tarball. */
async function verifyGuides(cwd: string) {
  const { checked, files } = await writeGuideExamples(cwd);
  await run(
    "node",
    [
      ...compilerArgs("NodeNext", false, files, "node"),
      "--typeRoots",
      join(directory, "node_modules/@types"),
    ],
    cwd
  );
  console.info(
    `${checked} TypeScript examples compile against the installed SDK.`
  );
}

try {
  const packOutput = JSON.parse(
    await run(
      "npm",
      ["pack", "--json", "--pack-destination", temporary],
      directory
    )
  ) as PackMetadata[] | Record<string, PackMetadata>;
  // npm 12 keys pack metadata by package name; earlier versions return an array.
  const packed = Array.isArray(packOutput)
    ? packOutput
    : Object.values(packOutput);
  assert.equal(packed.length, 1);
  const artifact = packed[0];
  assert.ok(artifact);
  assert.equal(artifact.name, manifest.name);
  assert.equal(artifact.version, manifest.version);
  const files = new Set(artifact.files.map((file) => file.path));
  for (const [name, conditions] of Object.entries(manifest.exports)) {
    for (const [condition, target] of Object.entries(conditions)) {
      for (const path of [target.types, target.default]) {
        assert.ok(
          files.has(path.replace(LEADING_DOT_SLASH, "")),
          `${name} ${condition}: ${path} is absent from the package`
        );
      }
    }
    assert.ok(conditions.import.types.endsWith(".d.ts"));
    assert.ok(conditions.require.types.endsWith(".d.cts"));
  }
  for (const [binName, binPath] of Object.entries(manifest.bin ?? {})) {
    assert.ok(
      files.has(binPath.replace(LEADING_DOT_SLASH, "")),
      `bin ${binName}: ${binPath} is absent from the package`
    );
  }

  const cwd = join(temporary, "consumer");
  await mkdir(cwd);
  await writeFile(
    join(cwd, "package.json"),
    JSON.stringify({ private: true, type: "module" })
  );
  await run(
    "npm",
    [
      "install",
      "--ignore-scripts",
      "--no-audit",
      "--no-fund",
      "--package-lock=false",
      join(temporary, artifact.filename),
    ],
    cwd
  );

  // Node's own resolver, in both module formats. The adapters need their
  // optional peers, so only the root entry loads in a bare project.
  await run(
    "node",
    [
      "--input-type=module",
      "--eval",
      "const sdk = await import('@zeroleaks/sdk'); if (typeof sdk.ZeroLeaks !== 'function') throw new Error('ESM entry has no ZeroLeaks export');",
    ],
    cwd
  );
  await run(
    "node",
    [
      "--input-type=commonjs",
      "--eval",
      "if (typeof require('@zeroleaks/sdk').ZeroLeaks !== 'function') throw new Error('CommonJS entry has no ZeroLeaks export');",
    ],
    cwd
  );
  console.info("The root entry loads as ESM and as CommonJS.");

  const binPath = join(cwd, "node_modules", ".bin", "zeroleaks-ci");
  const versionOutput = (await run(binPath, ["--version"], cwd)).trim();
  assert.equal(versionOutput, manifest.version);
  const helpOutput = await run(binPath, ["--help"], cwd);
  assert.ok(helpOutput.includes("zeroleaks-ci"));
  for (const flag of [
    "--expected-control-revision",
    "--require-policy",
    "--fail-on-open",
  ]) {
    assert.ok(
      helpOutput.includes(flag),
      `Missing gate option in packaged CLI: ${flag}`
    );
  }
  console.info("The installed zeroleaks-ci bin runs --version and --help.");

  const fixtures = [
    { extension: "mts", resolution: "NodeNext" },
    { extension: "cts", resolution: "NodeNext" },
    { extension: "ts", resolution: "Bundler" },
  ] as const;
  for (const { extension, resolution } of fixtures) {
    const label = `${resolution} .${extension}`;
    await writeFile(join(cwd, `root.${extension}`), rootTypes);
    await writeFile(join(cwd, `root-error.${extension}`), rootTypeError);
    // With library checking on, an extensionless re-export inside the
    // package's own declarations is reported as TS2834.
    for (const skipLibCheck of [true, false]) {
      await run(
        "node",
        compilerArgs(resolution, skipLibCheck, [`root.${extension}`]),
        cwd
      );
    }
    await assertTypeErrors(
      label,
      compilerArgs(resolution, true, [`root-error.${extension}`]),
      cwd,
      1
    );
    console.info(`${label}: root types resolve and a type error is reported.`);
  }

  // These examples use disposable local stores with no network or credentials.
  for (const file of [
    "business-rules.ts",
    "execution-receipts.ts",
    "release-promotion.ts",
  ]) {
    await run(
      "bun",
      [join(cwd, "node_modules", manifest.name, "examples", file)],
      cwd
    );
  }
  console.info(
    "The packaged reservation, execution receipt and release promotion examples match their expected decisions."
  );

  // The SDK can also be published from a checkout without the platform docs.
  if (process.argv.includes("--with-guides")) {
    await verifyGuides(cwd);
  }

  // The adapters import types from their optional peers. The SDK's own
  // development copies stand in for a consumer's, so nothing is downloaded.
  for (const peer of ["ai", "openai"]) {
    await symlink(
      join(directory, "node_modules", peer),
      join(cwd, "node_modules", peer)
    );
  }
  for (const { extension, resolution } of fixtures) {
    const label = `${resolution} .${extension}`;
    await writeFile(join(cwd, `adapters.${extension}`), adapterTypes);
    await writeFile(join(cwd, `adapters-error.${extension}`), adapterTypeError);
    await run(
      "node",
      compilerArgs(resolution, true, [`adapters.${extension}`]),
      cwd
    );
    await assertTypeErrors(
      label,
      compilerArgs(resolution, true, [`adapters-error.${extension}`]),
      cwd,
      2
    );
    console.info(
      `${label}: adapter types resolve and type errors are reported.`
    );
  }
  console.info(`SDK ${manifest.version} package verified.`);
} finally {
  await rm(temporary, { recursive: true, force: true });
}
