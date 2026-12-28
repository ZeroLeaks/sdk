import { readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";

// These are the application inputs the guides assume. Keep snippets in their
// own modules so unrelated examples cannot supply a missing variable or import.
const clientInput =
  'declare const zeroleaks: import("@zeroleaks/sdk").ZeroLeaks;';
const configInput = "declare const configId: string;";
const agentInput = "declare const agentConfigId: string;";
const endpointInputs = `${clientInput}\n${configInput}`;
const verificationInputs = `${clientInput}\n${agentInput}`;
const toolInputs = `declare const request: Request, name: string, args: unknown;
declare function execute(value: unknown): Promise<unknown>;`;
const examples = {
  "business-rules": ["", ""],
  ci: ["", "", "", ""],
  "endpoint-scans": [
    clientInput,
    toolInputs,
    endpointInputs,
    endpointInputs,
    endpointInputs,
    endpointInputs,
  ],
  "fix-verification": [agentInput, verificationInputs, verificationInputs],
  index: [""],
  "release-evidence": ["", "", "", "", "", "", ""],
  triage: [configInput, ""],
};
const typeScriptFence = /^```(?:typescript|ts)\r?\n([\s\S]*?)^```[ \t]*\r?$/gmu;

/** Prepare consumer modules for the source and installed package typechecks. */
export async function writeGuideExamples(cwd: string) {
  const files: string[] = [];
  let checked = 0;
  for (const [name, contexts] of Object.entries(examples)) {
    const guide = await readFile(
      resolve(import.meta.dirname, "../../../content/docs/sdk", `${name}.mdx`),
      "utf8"
    );
    const snippets = Array.from(
      guide.matchAll(typeScriptFence),
      (match) => match[1]
    );
    if (snippets.length !== contexts.length) {
      throw new Error(`Update the example inputs for ${name}.mdx`);
    }
    checked += snippets.length;
    // The second business-rules example continues with the first one's policy.
    const modules =
      name === "business-rules" ? [snippets.join("\n")] : snippets;
    for (const [index, source] of modules.entries()) {
      const file = `guide-${name}-${index + 1}.mts`;
      await writeFile(join(cwd, file), `${contexts[index]}\n${source}\n`);
      files.push(file);
    }
  }
  return { checked, files };
}
