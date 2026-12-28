import { expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { writeGuideExamples } from "../scripts/guide-examples";

test("the workflow examples and platform guides compile as strict SDK consumers", async () => {
  const sdk = fileURLToPath(new URL("../", import.meta.url));
  const dir = mkdtempSync(join(sdk, ".ci-docs-"));
  try {
    const files = [
      "../examples/business-rules.ts",
      "../examples/execution-receipts.ts",
    ];
    // Standalone SDK checkouts have only the examples shipped in the package.
    // The platform also requires the guides in sdk:verify-package.
    if (existsSync(resolve(sdk, "../../content/docs/sdk"))) {
      files.push(...(await writeGuideExamples(dir)).files);
    }
    writeFileSync(
      join(dir, "tsconfig.json"),
      JSON.stringify({
        compilerOptions: {
          strict: true,
          noEmit: true,
          target: "ES2022",
          module: "ESNext",
          moduleResolution: "Bundler",
          skipLibCheck: true,
          types: ["node"],
          paths: { "@zeroleaks/sdk": ["../src/index.ts"] },
        },
        files,
      })
    );
    const result = spawnSync(join(sdk, "node_modules/.bin/tsc"), ["-p", dir], {
      cwd: sdk,
    });
    expect(result.stdout.toString() + result.stderr.toString()).toBe("");
    expect(result.status).toBe(0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
