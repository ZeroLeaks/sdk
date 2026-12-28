import { appendFile, mkdir, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";

export interface CliIo {
  env?: Record<string, string | undefined>;
  stdout?: (chunk: string) => void;
  stderr?: (chunk: string) => void;
  fetch?: typeof globalThis.fetch;
  cwd?: string;
}

export function validateOptionValues(
  values: Record<string, unknown>,
  tokens: readonly { kind: string; name?: string }[]
) {
  const seen = new Set<string>();
  for (const { kind, name } of tokens) {
    if (kind !== "option" || name === undefined) {
      continue;
    }
    const value = values[name];
    if (typeof value === "string" && !value.trim()) {
      throw new Error(`Provide a nonblank value for --${name}.`);
    }
    if (seen.has(name)) {
      throw new Error(`Pass --${name} only once.`);
    }
    seen.add(name);
  }
}

export const writeFileEnsuringDir = async (
  filePath: string,
  content: string,
  cwd: string
): Promise<string> => {
  const fullPath = resolve(cwd, filePath);
  await mkdir(dirname(fullPath), { recursive: true });
  await writeFile(fullPath, content, "utf8");
  return fullPath;
};

export const emitSummary = async (
  markdown: string,
  summaryFlag: string | undefined,
  env: Record<string, string | undefined>,
  cwd: string,
  stdout: (chunk: string) => void,
  stderr: (chunk: string) => void,
  statusLine: string
): Promise<void> => {
  if (summaryFlag) {
    await writeFileEnsuringDir(summaryFlag, markdown, cwd);
    stderr(`${statusLine}\n`);
    return;
  }
  const githubSummary = env.GITHUB_STEP_SUMMARY?.trim();
  if (githubSummary) {
    const fullPath = resolve(cwd, githubSummary);
    await mkdir(dirname(fullPath), { recursive: true });
    await appendFile(fullPath, `${markdown}\n`, "utf8");
    stderr(`${statusLine} (summary appended to GITHUB_STEP_SUMMARY)\n`);
    return;
  }
  stdout(markdown);
};
