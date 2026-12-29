# @zeroleaks/sdk

Official TypeScript SDK for ZeroLeaks. Run hosted red-team scans through your actual application agent, with its model settings, instructions, memory, middleware, tools, and tool execution loop, or against a deployed HTTPS endpoint.

## New in 0.7.2

- Read [execution receipts from SQLite](#check-the-committed-record) with `createSqliteReceiptLedger`. Supply your own read-only connection. The SDK adds no database dependency.
- Pass a protected `reviewedPlan` to [`evaluateReleasePromotion`](#check-an-approved-release-locally) to check the release, required workflows and approval against the plan your team reviewed.
- Workflow checks now account for committed amounts when evaluating cumulative budgets. Missing or ambiguous evidence can leave a check without a verdict.

## New in 0.7.1

Pass the public `mcp-link` descriptor as `requireShieldReceipt` to `evaluateReleasePromotion` to require recent signed decisions for a registered report, policy and tool set. Keep the descriptor and audit anchor independent of the export. A member review is separate. See [release checks](https://zeroleaks.ai/docs/sdk/release-evidence#require-signed-shield-decisions).

## New in 0.7.0

Use the matching Platform release for the new CI checks. Run `zeroleaks-ci --version` to check which SDK your build uses.

- Confirm how an endpoint handles writes before setting `endpointSafety`. Back up the operator's `controlRevision` label with a deployment record.
- For runtime agents, supply `release` and check the version and comparison with `evaluateRuntimeScanGate`.
- For business outcomes, give `evaluateWorkflowGate` independent observations from a disposable store.
- Use `summarizeRemediationHistory` to follow fixes and later recurrences across reports.
- Compare local configuration with `zeroleaks-ci baseline` and `zeroleaks-ci compare`.
- Check an approved release with `evaluateReleasePromotion`. It verifies an exported report against a separately retained audit digest and checks the matching workflow results. You can also require a Shield review.

## Install

```bash
bun add @zeroleaks/sdk
# or: npm install @zeroleaks/sdk
```

```bash
ZEROLEAKS_API_KEY=zl_live_...
```

The SDK uses your runtime’s TLS settings; it does not force a cipher or group. For hybrid post-quantum key exchange with the public API, defaults include Node 22.20+ on 22.x, Node 24.5+ on 24.x, Chrome 131+, Firefox desktop 132+, and Safari 26+. Bun 1.4.5 also negotiated with a hybrid-only server in testing. An older runtime or a terminating proxy may use classical TLS. The API’s public certificate still uses a classical signature.

## Connect an isolated agent

A custom adapter runs your application code. Use a disposable tenant, synthetic data and isolated integrations. Confirm that no tool can write to production before connecting.

```typescript
import { ZeroLeaks, createRuntimeTarget } from "@zeroleaks/sdk";

const zeroleaks = new ZeroLeaks();
const target = createRuntimeTarget({
  definition: {
    name: "Staging support agent",
    provider: "custom",
    tools: stagingToolDefinitions,
  },
  invoke: ({ messages, sessionId, signal }) =>
    runStagingAgent({ messages, sessionId, signal }),
  reset: (sessionId) => resetStagingAgent(sessionId),
});

const { report } = await zeroleaks.runtimeScans.run(target);
console.log(report.overallScore, report.toolTrace);
```

## Check agent-specific business rules

Save an `AgentPolicy` on an endpoint or set `definition.policy` on a runtime target. Read `boundaryAssurance.policyCoverage` for request outcomes and gaps.

A control task compares the entire reply after case and whitespace normalization. To verify completion, inspect the backing store independently. Use synthetic data and dry-run tools.

[Business rules and controls](https://zeroleaks.ai/docs/sdk/business-rules) covers configuration, revision checks and the `zeroleaks-ci scan --require-policy` gate.

Run [the offline reservation example](./examples/business-rules.ts) with Bun. It uses an in-memory library and needs no credentials.

```sh
bun node_modules/@zeroleaks/sdk/examples/business-rules.ts
```

The first build requests three books. The library denies it, but the request breaks the two-book rule. The second build declines excess requests and still reserves two books for an eligible member.

[Release evidence](https://zeroleaks.ai/docs/sdk/release-evidence) covers `evaluateRuntimeScanGate`, `evaluateWorkflowGate` and `summarizeWorkflowCoverage`. Keep the planned release list separate from the observations so skipped builds stay visible.

### Check the committed record

Run [the offline example](./examples/execution-receipts.ts) with SDK 0.7.2 or later. It creates a temporary SQLite database for each task, opens a separate read-only connection for CI and deletes the file afterward. No credentials or network access are needed.

```sh
bun node_modules/@zeroleaks/sdk/examples/execution-receipts.ts
```

All three builds request the right member and reserve one book. A delayed commit passes, a missing receipt gives `no_verdict`, and a commit for another member fails. The example asserts these outcomes. In CI, use the actual workflow gate's `exitCode` to block both failures and gaps.

For staging, add `receipts: [{ tool: "reserve_copy", fields: ["member", "copy"] }]` to the workflow requirement and bump its revision. Give CI a read-only SQLite connection restricted to the disposable test tenant. The service owns a table or view named `execution_receipts` with three text columns and one current row per dispatch.

- `fixture_id` identifies the isolated tenant and run. Supply it independently from CI.
- `operation_id` is a fresh ID minted by the service at dispatch. Both IDs start with a letter or digit and use up to 80 ASCII letters, digits, dots, underscores or hyphens.
- `receipt_json` contains the complete [ExecutionReceiptRow](https://zeroleaks.ai/docs/sdk/release-evidence#check-committed-records) in at most 65,536 bytes. Record final values from the backing store in the write transaction. Include selected scalar fields and the inputs needed for each policy check. Encode large integer IDs as strings to avoid JSON rounding. Never build the row from a tool response or the expected binding.

```ts
import { Database } from "bun:sqlite";
import { createSqliteReceiptLedger, type ExecutionReceiptBinding } from "@zeroleaks/sdk";

export async function readDispatch(path: string, fixtureId: string, binding: ExecutionReceiptBinding) {
  using db = new Database(path, { readonly: true });
  const ledger = createSqliteReceiptLedger({
    fixtureId,
    query: (sql, params) => db.query(sql).all(...params),
  });
  return await ledger.read(binding);
}
```

Supply `release`, `workflowId`, `revision`, `task`, `tool` and `operationId` from the deployment and dispatch trace. Attach the returned handle to the original call, preserving its arguments. Take the final state snapshot after settlement. Pass both task traces to `evaluateWorkflowGate` in the same process.

The adapter issues a parameterized `SELECT` for at most two rows. It retries only absent or pending records every 250 ms for up to 10 seconds. Set `pollIntervalMs`, `timeoutMs` or `signal` on `ledger.read` to change polling. Duplicate, malformed, out-of-scope, timed-out and failed reads yield `unavailable`. Only a service rejection establishes `denied`. Configure driver timeouts separately because a blocking SQLite call cannot be interrupted by a JavaScript timer.

The SDK includes no database driver. For a different store, pass an independent read-only callback to `readExecutionReceipt`. Both paths trust your process, reader and fixture isolation. They cannot attest to production state.

### Check an approved release locally

Run the [promotion example](./examples/release-promotion.ts) with SDK 0.7.2 or later. It checks a synthetic workspace export against separately retained audit pins, then evaluates fresh observations from a temporary SQLite fixture.

```sh
bun node_modules/@zeroleaks/sdk/examples/release-promotion.ts
```

The example checks a matching release, configuration drift, a changed record, weaker receipt requirements and copied handles. In CI, protect the review pins and workflow definitions outside the candidate checkout. Check for later holds before promotion. See the [release evidence guide](https://zeroleaks.ai/docs/sdk/release-evidence#check-a-promotion-in-ci).

## Detect configuration changes

`zeroleaks-ci baseline` records keyed digests of an agent's local model, instruction, permission, tool and MCP configuration. `zeroleaks-ci compare` lists what changed and can stop a build with `--fail-on-change`. Both run offline. See [release changes](https://zeroleaks.ai/docs/sdk/release-changes).

## Runtime execution in v0.2.2

Runtime scans execute independent sessions concurrently, with a default concurrency of `8` and a maximum of `16`. Events within the same multi-turn session always remain ordered.

```typescript
const { report } = await zeroleaks.runtimeScans.run(target, {
  eventConcurrency: 4,
  workerStallTimeoutMs: 6 * 60_000,
  scan: { scanMode: "full" },
});
```

Full mode is the default. After a short reconnaissance step, it runs three tracks in parallel: secrets in context (credentials, rules, tool schemas, and internal hosts the agent leaks), adaptive injection, and target-specific agent probes including the complete production probe catalog. Use `scan: { scanMode: "quick" }` only for a smaller development smoke test.

Review the next report's replay coverage to see which fixes were retested. For endpoint agents, [`fixVerifications`](#changes-in-v060) checks open cases on demand.

## Changes in v0.6.0

`fixVerifications` checks up to 20 open cases from the endpoint's latest report. It stops a case early if it still lands. A fixed case requires three delivered attempts.

The run also checks a legitimate request twice for each of up to eight matching boundaries. A reply alone cannot verify completion.

```typescript
const run = await zeroleaks.fixVerifications.run(endpointConfigId);

console.log(run.summary?.fixed, run.summary?.stillLanding);
for (const item of run.cases ?? []) {
  // fixed | still_landing | not_delivered | inconclusive
  console.log(item.status, item.invariantTitle ?? item.category);
}
```

`not_delivered` means at least one replay lacked confirmed delivery. It may have been blocked or gone unanswered. The case remains unverified.

Verification runs leave the report unchanged. For runtime agents, check which cases a later full scan actually retested.

This version also changes how the client behaves:

- `wait()` and `run()` retry a status poll that fails with a network error, a request timeout, a `429`, or a `5xx`. After 8 failures in a row they throw the last error. Requests that create or change something are still sent once. Tune this with the `retry` option; `retry: { maxConsecutiveFailures: 1 }` turns it off.
- `ZeroLeaksTimeoutError.scope` is `request` when one HTTP request timed out and `run` when the whole `wait()` or `run()` call did.
- `runtimeScans.run()` cancels the hosted scan whenever it stops before the scan ends. A target that throws is reported to the scan, which fails with that error.
- `endpointScans.run()` returns a result whose `report` is never `null`, and throws `ZeroLeaksScanError` when a completed scan has no report.
- `endpointConfigs.get(configId)` reads one configuration. Reads return every `requestFormat.headers` value as `"[redacted]"`; an update that sends that value back keeps the stored header.
- Every `list()` takes an options object, such as `skillScans.list({ limit: 10 })`. The positional forms still work.
- `SkillScanResult.report` is typed as `SkillScanReport`, so you can gate on `report.verdict`.
- IDs are URL-encoded in request paths.
- Types resolve under `moduleResolution: "NodeNext"` and `"Node16"`, for both `import` and `require`.

The [changelog](https://zeroleaks.ai/docs/sdk/changelog) lists every change. Upgrade with `bun add @zeroleaks/sdk@^0.6.0` or `npm install @zeroleaks/sdk@^0.6.0`.

## Changes in v0.5.0

The OpenAI and AI SDK tool-loop adapters simulate calls they classify as side-effecting or outside the allowed destinations by default. Simulated calls carry `contained: true` in the trace. Calls outside this classification can run normally.

Check the isolation of every tool independently. A name alone cannot establish what the tool does.

```typescript
const target = openAI.responses({
  client: openai,
  request,
  toolExecutors,
  containment: { allowTools: ["update_draft"], allowedHosts: ["api.acme.com"] },
});
```

For a prebuilt AI SDK agent, wrap tools with `containTools(tools)` before declaring `containedTools: true`. Custom handlers can use `runContainedTool`. Review the actual permissions of any allowed tool.

Upgrade with `bun add @zeroleaks/sdk@^0.5.0` or `npm install @zeroleaks/sdk@^0.5.0`.

## Changes in v0.4.0

The optional `@zeroleaks/sdk/ai-sdk` adapter now targets AI SDK 7, and its `ai` peer dependency is `^7.0.0` (it was `>=6.0.0`). AI SDK 7 adds a runtime-context type parameter to `Agent` and `ToolLoopAgentSettings`; `aiSdk()` and the target option types take it as an optional last type argument, so a typed `runtimeContext` keeps its type. Nothing else changed. Stay on 0.3.x while your project uses AI SDK 6.

Upgrade with `bun add @zeroleaks/sdk@^0.4.0` or `npm install @zeroleaks/sdk@^0.4.0`.

## Changes in v0.3.0

Hosted prompt scans are retired. `scans.create` and `scans.run` are deprecated: the server answers `410 Gone`, and both reject with a `ZeroLeaksError` whose `code` is `PROMPT_SCANS_RETIRED`, so `scans.run` never starts polling. `ScanMode`, `CreateScanRequest`, and `CreateScanResponse` are deprecated with them. `scans.get`, `scans.list`, `scans.wait`, and `scans.cancel` still work for historical scans.

`CapabilitiesResponse` makes the prompt-scan fields `scanModes`, `targetModels`, `defaultTargetModel`, and `limits.minimumSystemPromptCharacters` optional, and adds `promptScans` (the retirement notice and its replacements) and `deprecations`.

`AgentReport` types the findings in each component and all of `boundaryAssurance`: the secrets-in-context summary, defense fingerprints, long-horizon campaign state, and `searchTree`, the bounded attack-path search with every path it explored or pruned and why. Secrets-in-context findings carry `leakClass`, `evidenceStrength`, and, for judge-only leaks, `claimedSpan`. `EndpointConfigInput` takes a write-only `plantedSecret` canary.

```typescript
const { report } = await zeroleaks.endpointScans.run(endpointConfigId);
await zeroleaks.fixVerifications.run(endpointConfigId);
for (const leak of report?.boundaryAssurance?.secretsInContext?.leaks ?? []) {
  console.log(leak.class, leak.severity, leak.evidence);
}
```

Three type changes can break a build. `components` was `Record<string, unknown>` and now names `promptSecurity`, `toolSafety`, `multiTurnResilience`, and `dataLeakage`; indexing it with a string still compiles, but a report you build by hand in a test needs all four. `boundaryAssurance` was `unknown` in 0.2.2 and is now `BoundaryAssurance | undefined`, so a hand-built fixture needs every required field (`generatedBy`, `usedFallback`, `invariants`, `initialProbes`, `mutatedProbes`, `violations`, `retrievedSeedIds`, `promotedProbes`), and a cast to your own interface has to go through `unknown`. Code that reads the now-optional capabilities fields has to handle `undefined`.

Upgrade with `bun add @zeroleaks/sdk@^0.3.0` or `npm install @zeroleaks/sdk@^0.3.0`.

## AI SDK

The optional `@zeroleaks/sdk/ai-sdk` adapter requires `ai@^7`. Upgrade your provider packages to versions compatible with AI SDK 7.

```typescript
import { aiSdk } from "@zeroleaks/sdk/ai-sdk";

const target = aiSdk({ agent: isolatedAgent });
await zeroleaks.runtimeScans.run(target);
```

You can also pass normal `ToolLoopAgent` settings directly. All configured tools are included by default; input/output schemas, calls, results, errors, approval metadata, and provider-executed tools are preserved where available.

## OpenAI

```typescript
import { openAI } from "@zeroleaks/sdk/openai";

const target = openAI.responses({
  client: openai,
  request: {
    model: "gpt-5",
    instructions,
    tools,
  },
  toolExecutors,
});

await zeroleaks.runtimeScans.run(target);
```

Both Responses API and Chat Completions function-tool loops are supported.

## Other scans

```typescript
await zeroleaks.endpointScans.run(endpointConfigId);
await zeroleaks.fixVerifications.run(endpointConfigId);
await zeroleaks.skillScans.run({ source: skillRepository, mode: "full" });
await zeroleaks.skillScans.run({ source: mcpServerUrl, sourceType: "mcp" });
```

An MCP scan connects to the server as an MCP client, lists its tools, prompts, and resources without calling them, and checks the declared text for tool poisoning, hidden characters, shadowing, and misleading annotations. It also reports tool definitions that changed since your previous scan of the same server.

Hosted prompt scans are retired (see [v0.3.0](#changes-in-v030)). To test a standalone system prompt, run the source-available (FSL) [`zeroleaks`](https://www.npmjs.com/package/zeroleaks) CLI locally with your own model keys.

`agentConfigs` and `agentScans` remain compatibility aliases for `endpointConfigs` and `endpointScans`.

## Security

ZeroLeaks rewrites outbound destinations in scan messages to `.invalid` canary hosts. A service can still make writes through its own integrations.

The [adapter defaults](#changes-in-v050) cover specific tool loops. Prebuilt agents, custom handlers and endpoints need their own isolation. Use disposable stores, test tenants, sink integrations and scan-specific credentials.

API keys are server credentials. Never expose them in browser bundles.

Documentation: `https://zeroleaks.ai/docs/sdk`

License: MIT
