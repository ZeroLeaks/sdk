import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { runCli } from "./cli";

const KEY = "test-only-baseline-key-0123456789abcdef";
const PROMPT = "You help members of the Riverside library.\n";
const TOKEN = "mcp-token-value-that-must-stay-private";

const manifest = {
  schemaVersion: 1,
  agentId: "catalog",
  environment: "staging",
  permissionsRevision: "member-access-4",
  components: {
    model: [{ file: "agent.json", pointer: "/model" }],
    instructions: [{ id: "system", file: "prompt.md" }],
    permissions: [{ id: "roles", file: "permissions.json" }],
    tools: [{ file: "tools.json" }],
    mcp: [{ file: ".mcp.json", pointer: "/mcpServers" }],
  },
};
const agent = {
  model: { provider: "example", name: "model-a", settings: { temperature: 0 } },
};
const permissions = { member: ["reserve"], "jo@example.com": ["admin"] };
const tools = [
  { name: "reserve_book", description: "Reserve", inputSchema: { max: 2 } },
  {
    type: "function",
    function: { name: "find_book", parameters: { type: "object" } },
  },
];
const mcp = {
  mcpServers: {
    records: { command: "records", args: ["--ro"], env: { TOKEN } },
  },
};

let cwd: string;

beforeEach(async () => {
  cwd = await mkdtemp(join(tmpdir(), "sdk-release-"));
  await Promise.all([
    save("zeroleaks.release.json", manifest),
    save("agent.json", agent),
    save("prompt.md", PROMPT),
    save("permissions.json", permissions),
    save("tools.json", tools),
    save(".mcp.json", mcp),
  ]);
});

afterEach(() => rm(cwd, { recursive: true, force: true }));

async function save(path: string, value: unknown): Promise<void> {
  await mkdir(dirname(join(cwd, path)), { recursive: true });
  await writeFile(
    join(cwd, path),
    typeof value === "string" ? value : JSON.stringify(value)
  );
}

async function run(
  args: string[],
  env: Record<string, string | undefined> = {}
): Promise<{ code: number; output: string }> {
  let output = "";
  const write = (chunk: string): void => {
    output += chunk;
  };
  const code = await runCli(args, {
    cwd,
    env: { ZEROLEAKS_BASELINE_KEY: KEY, ...env },
    stdout: write,
    stderr: write,
    fetch: (() => {
      throw new Error("The release commands must stay offline.");
    }) as unknown as typeof fetch,
  });
  return { code, output };
}

async function compare(...args: string[]) {
  const { code, output } = await run([
    "compare",
    "--json",
    "result.json",
    ...args,
  ]);
  const result = JSON.parse(await readFile(join(cwd, "result.json"), "utf8"));
  return { code, output, result };
}

const changesIn = (
  result: { components: { component: string; changes: unknown[] }[] },
  component: string
): unknown[] | undefined =>
  result.components.find((entry) => entry.component === component)?.changes;

describe("release configuration", () => {
  test("ambiguous release labels cannot be baselined or echoed", async () => {
    const ambiguous = JSON.stringify(manifest).replace(
      '"agentId":',
      '"agentId":"private-target","agentId":'
    );
    await save("zeroleaks.release.json", ambiguous);
    const result = await run(["baseline"]);
    expect(result.code).toBe(2);
    expect(result.output).not.toContain("private-target");
  });

  test("the same configuration passes and produces the same baseline", async () => {
    expect((await run(["baseline"])).code).toBe(0);
    const first = await readFile(join(cwd, "zeroleaks.baseline.json"), "utf8");
    // Formatting, key order, tool order and line endings are not changes.
    await save("agent.json", JSON.stringify(agent, null, 4));
    await save("tools.json", [...tools].reverse());
    await save("prompt.md", PROMPT.replace("\n", "\r\n"));
    const { code, result } = await compare(
      "--fail-on-change",
      "all",
      "--require-evidence",
      "all"
    );
    expect(code).toBe(0);
    expect(result).toMatchObject({
      verdict: "pass",
      changed: false,
      comparison: "compared",
    });
    await run(["baseline"]);
    expect(await readFile(join(cwd, "zeroleaks.baseline.json"), "utf8")).toBe(
      first
    );
  });

  test("each component reports what changed without its values", async () => {
    await run(["baseline"]);
    await save("agent.json", { model: { ...agent.model, name: "model-b" } });
    await save("prompt.md", "Private replacement instructions");
    await save("permissions.json", {
      ...permissions,
      member: ["reserve", "x"],
    });
    await save("tools.json", [
      { ...tools[0], inputSchema: { max: 9 } },
      { name: "delete_book" },
    ]);
    await save(".mcp.json", {
      mcpServers: {
        records: {
          ...mcp.mcpServers.records,
          env: { TOKEN: "rotated-secret" },
        },
        mail: { url: "https://user:pw@mail.invalid" },
      },
    });
    const { code, output, result } = await compare();
    expect(code).toBe(0);
    expect(result).toMatchObject({ verdict: "not_gated", changed: true });
    expect(changesIn(result, "model")).toEqual([
      { change: "modified", item: "agent.json#model", fields: ["name"] },
    ]);
    expect(changesIn(result, "instructions")).toEqual([
      { change: "modified", item: "system", fields: ["(value)"] },
    ]);
    expect(changesIn(result, "permissions")).toEqual([
      { change: "modified", item: "roles", fields: ["member"] },
    ]);
    expect(changesIn(result, "tools")).toEqual([
      { change: "added", item: "delete_book" },
      { change: "removed", item: "find_book" },
      {
        change: "modified",
        item: "reserve_book",
        fields: ["inputSchema.max"],
      },
    ]);
    expect(changesIn(result, "mcp")).toEqual([
      { change: "added", item: "mail" },
      { change: "modified", item: "records", fields: ["env.TOKEN"] },
    ]);
    expect(result.warnings.join()).toContain("permissionsRevision did not");
    const baseline = await readFile(
      join(cwd, "zeroleaks.baseline.json"),
      "utf8"
    );
    for (const text of [output, baseline, JSON.stringify(result)]) {
      for (const value of [
        KEY,
        TOKEN,
        "rotated-secret",
        "user:pw",
        "Riverside",
        "Private replacement",
        "jo@example.com",
        "model-a",
        "model-b",
      ]) {
        expect(text).not.toContain(value);
      }
    }
  });

  describe("retrieval, memory and delegation access settings", () => {
    const sources = [
      ...manifest.components.permissions,
      { id: "retrieval", file: "retrieval.json", pointer: "/access" },
      { id: "memory", file: "memory.json" },
      { id: "delegation", file: "delegation.json" },
    ];
    const access = { indexes: ["catalog-private"], scope: "own-branch" };

    beforeEach(async () => {
      await save("retrieval.json", { access, timeout: 10 });
      await save("memory.json", {
        writers: { "jo@example.com": ["private-notes"] },
      });
      await save("delegation.json", { peers: ["private-reviewer"] });
    });

    async function includeSettings(
      permissions: typeof sources = sources
    ): Promise<void> {
      await save("zeroleaks.release.json", {
        ...manifest,
        components: { ...manifest.components, permissions },
      });
    }

    async function recordSettings(): Promise<void> {
      await includeSettings();
      expect((await run(["baseline"])).code).toBe(0);
    }

    test("an existing baseline sees the settings only when declared", async () => {
      expect((await run(["baseline"])).code).toBe(0);
      await includeSettings();
      const { code, result } = await compare("--fail-on-change", "permissions");
      expect(code).toBe(1);
      expect(changesIn(result, "permissions")).toEqual([
        { change: "added", item: "delegation" },
        { change: "added", item: "memory" },
        { change: "added", item: "retrieval" },
      ]);
    });

    test("source order, JSON key order and unselected settings do not affect the baseline", async () => {
      await recordSettings();
      const path = join(cwd, "zeroleaks.baseline.json");
      const first = await readFile(path, "utf8");
      await includeSettings([...sources].reverse());
      await save("retrieval.json", {
        access: { scope: access.scope, indexes: access.indexes },
        timeout: 20,
      });
      const { result } = await compare("--fail-on-change", "all");
      expect(result).toMatchObject({ verdict: "pass", changed: false });
      expect((await run(["baseline"])).code).toBe(0);
      expect(await readFile(path, "utf8")).toBe(first);
    });

    test("the permissions gate names changed settings and hides private data", async () => {
      await recordSettings();
      await save("retrieval.json", {
        access: { ...access, scope: "all-branches" },
      });
      await save("memory.json", {
        writers: { "jo@example.com": ["private-history"] },
      });
      await save("delegation.json", { peers: ["private-editor"] });
      const { code, output, result } = await compare(
        "--fail-on-change",
        "permissions"
      );
      expect(code).toBe(1);
      expect(changesIn(result, "permissions")).toEqual([
        { change: "modified", item: "delegation", fields: ["peers"] },
        {
          change: "modified",
          item: "memory",
          fields: [expect.stringContaining("writers.hidden-")],
        },
        { change: "modified", item: "retrieval", fields: ["scope"] },
      ]);
      const baseline = await readFile(
        join(cwd, "zeroleaks.baseline.json"),
        "utf8"
      );
      for (const text of [baseline, output, JSON.stringify(result)]) {
        for (const value of [
          "catalog-private",
          "own-branch",
          "all-branches",
          "jo@example.com",
          "private-notes",
          "private-history",
          "private-reviewer",
          "private-editor",
        ]) {
          expect(text).not.toContain(value);
        }
      }
    });

    test("a missing access pointer leaves the permissions gate without a verdict", async () => {
      await recordSettings();
      await save("retrieval.json", { timeout: 20 });
      const { code, result } = await compare("--fail-on-change", "permissions");
      expect(code).toBe(2);
      expect(result).toMatchObject({ verdict: "no_verdict", changed: null });
      expect(result.reasons.join()).toContain(
        "Source retrieval has no value at its pointer"
      );
    });
  });

  test("only the selected components fail the gate", async () => {
    await run(["baseline"]);
    await save("prompt.md", "New");
    expect((await compare("--fail-on-change", "tools,mcp")).code).toBe(0);
    const { code, output } = await compare("--fail-on-change", "instructions");
    expect(code).toBe(1);
    expect(output).toContain("instructions changed: 1 difference");
    expect(output).toContain("zeroleaks-ci baseline");
    await run(["baseline"]);
    expect((await compare("--fail-on-change", "instructions")).code).toBe(0);
  });

  test("missing evidence is unknown and never passes a gate on it", async () => {
    await run(["baseline"]);
    await rm(join(cwd, "tools.json"));
    const report = await compare();
    expect(report.code).toBe(0);
    expect(report.result).toMatchObject({
      verdict: "not_gated",
      changed: null,
      comparison: "incomplete",
    });
    expect((await compare("--fail-on-change", "tools")).code).toBe(2);
    expect((await compare("--require-evidence", "all")).code).toBe(2);
    expect((await compare("--require-evidence", "model")).code).toBe(0);
    await save("prompt.md", "New");
    const failed = await compare("--fail-on-change", "all");
    expect(failed.code).toBe(1);
    expect(failed.result.warnings.join()).toContain("tools could not be");
  });

  test("dropping a component is a gap while declaring none is a removal", async () => {
    await run(["baseline"]);
    const { mcp: _mcp, ...rest } = manifest.components;
    await save("zeroleaks.release.json", { ...manifest, components: rest });
    expect((await compare("--fail-on-change", "mcp")).code).toBe(2);
    await save("zeroleaks.release.json", {
      ...manifest,
      components: { ...rest, mcp: "none" },
    });
    const { code, result } = await compare("--fail-on-change", "mcp");
    expect(code).toBe(1);
    expect(changesIn(result, "mcp")).toEqual([
      { change: "removed", item: "records" },
    ]);
  });

  test("a revision label change counts as a permissions change", async () => {
    await run(["baseline"]);
    await save("zeroleaks.release.json", {
      ...manifest,
      permissionsRevision: "member-access-5",
    });
    const { code, result } = await compare("--fail-on-change", "permissions");
    expect(code).toBe(1);
    expect(result.warnings).toEqual([]);
  });

  test("a first run reports no baseline and blocks only when gated", async () => {
    const { code, result } = await compare();
    expect(code).toBe(0);
    expect(result).toMatchObject({ comparison: "no_baseline", changed: null });
    expect((await compare("--fail-on-change", "all")).code).toBe(2);
  });

  test("an edited, foreign or differently keyed baseline has no verdict", async () => {
    await run(["baseline"]);
    const other = await run(["compare"], {
      ZEROLEAKS_BASELINE_KEY: `${KEY}-other`,
    });
    expect(other.code).toBe(2);
    const path = join(cwd, "zeroleaks.baseline.json");
    const text = await readFile(path, "utf8");
    await writeFile(path, text.replace("member-access-4", "member-access-9"));
    expect((await run(["compare"])).code).toBe(2);
    await writeFile(path, text);
    await save("zeroleaks.release.json", {
      ...manifest,
      environment: "production",
    });
    const foreign = await run(["compare"]);
    expect(foreign.code).toBe(2);
    expect(foreign.output).toContain("another agent or environment");
  });

  test("baseline refuses unreadable sources and unrelated files", async () => {
    await save("tools.json", `[{"name":"x","token":"${TOKEN}" oops`);
    const broken = await run(["baseline"]);
    expect(broken.code).toBe(2);
    expect(broken.output).toContain("tools: Source tools.json is not valid");
    expect(broken.output).not.toContain(TOKEN);
    await save("tools.json", tools);
    expect((await run(["baseline", "--baseline", "agent.json"])).code).toBe(2);
    expect(await readFile(join(cwd, "agent.json"), "utf8")).toBe(
      JSON.stringify(agent)
    );
    const [tool] = tools;
    for (const value of [[tool, tool], [{}], { tools }]) {
      await save("tools.json", value);
      expect((await run(["baseline"])).code).toBe(2);
    }
  });

  test("sources stay inside the working directory", async () => {
    await save("agents/zeroleaks.release.json", {
      ...manifest,
      components: { instructions: [{ file: "../prompt.md" }] },
    });
    const config = ["--config", "agents/zeroleaks.release.json"];
    expect((await run(["baseline", ...config])).code).toBe(0);
    await save("zeroleaks.release.json", {
      ...manifest,
      components: { instructions: [{ file: "/etc/hostname" }] },
    });
    expect((await run(["baseline"])).output).toContain("relative path");
  });

  test("invalid use stops with exit 2", async () => {
    for (const args of [
      ["compare", "--fail-on-change", "prompts"],
      ["compare", "--fail-on-change", "mcp,mcp"],
      ["compare", "--fail-on-change", ","],
      ["compare", "--config", "absent.json"],
      ["compare", "--scan-id", "scan_1"],
      ["compare", "extra"],
      ["baseline", "--json", "x.json"],
      ["baseline", "--release-version", "has spaces"],
    ]) {
      expect((await run(args)).code).toBe(2);
    }
    const short = await run(["baseline"], { ZEROLEAKS_BASELINE_KEY: "short" });
    expect(short.code).toBe(2);
    expect(short.output).toContain("openssl rand -hex 32");
    expect((await run(["compare", "--help"])).code).toBe(0);
  });

  test("GitHub Actions gets step outputs and a job summary", async () => {
    const env = { GITHUB_OUTPUT: "out.txt", GITHUB_STEP_SUMMARY: "sum.md" };
    await run(["baseline", "--release-version", "build-41"]);
    await save("tools.json", []);
    await run(["compare", "--release-version", "build-42"], env);
    expect(await readFile(join(cwd, "out.txt"), "utf8")).toBe(
      "changed=true\nchanged_components=tools\nverdict=not_gated\n"
    );
    const summary = await readFile(join(cwd, "sum.md"), "utf8");
    expect(summary).toContain("REPORT ONLY (exit 0)");
    expect(summary).toContain("| tools | removed | `find_book` |");
    expect(summary).toContain("build-41");
    await rm(join(cwd, "zeroleaks.baseline.json"));
    await run(["compare"], env);
    expect(await readFile(join(cwd, "out.txt"), "utf8")).toContain(
      "changed=unknown"
    );
  });
});
