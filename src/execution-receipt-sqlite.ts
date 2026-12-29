import { parseEvidenceJson } from "./evidence-json";
import {
  type ExecutionReceipt,
  type ExecutionReceiptBinding,
  type ExecutionReceiptOptions,
  pollExecutionReceipt,
} from "./execution-receipt";
import { isReleaseIdentifier } from "./runtime-release";

// Don't filter by status or release. A second row for this dispatch makes
// the evidence ambiguous, even if only one row would satisfy the gate.
const selectReceipt = `
  SELECT fixture_id, operation_id,
         CASE WHEN length(CAST(receipt_json AS BLOB)) <= 65536
              THEN receipt_json END AS receipt_json
  FROM execution_receipts
  WHERE fixture_id COLLATE BINARY = ? AND operation_id COLLATE BINARY = ?
  LIMIT 2`;

export interface SqliteReceiptLedgerOptions {
  /** Unique to this isolated tenant and CI run. Never take it from tool output. */
  fixtureId: string;
  /** Execute the supplied SELECT with positional parameters on a read-only connection. */
  query: (
    sql: string,
    params: readonly [fixtureId: string, operationId: string],
    signal: AbortSignal
  ) => readonly unknown[] | Promise<readonly unknown[]>;
}

export interface ExecutionReceiptLedger {
  read(
    binding: ExecutionReceiptBinding,
    options?: ExecutionReceiptOptions
  ): Promise<ExecutionReceipt>;
}

/**
 * Poll a single current row in a local SQLite table or view. The application
 * owns the read-only connection, driver cancellation and fixture isolation.
 */
export function createSqliteReceiptLedger({
  fixtureId,
  query,
}: SqliteReceiptLedgerOptions): ExecutionReceiptLedger {
  if (!isReleaseIdentifier(fixtureId) || typeof query !== "function") {
    throw new TypeError(
      "Supply a fixture identifier and a SQLite query function."
    );
  }
  return {
    async read(binding, options = {}) {
      const expected = { ...binding, release: { ...binding?.release } };
      const { operationId } = expected;
      return await pollExecutionReceipt(
        async (signal) => {
          const rows = await query(
            selectReceipt,
            [fixtureId, operationId],
            signal
          );
          if (!Array.isArray(rows) || rows.length > 1) {
            return undefined;
          }
          if (!rows.length) {
            return null;
          }
          const [row] = rows;
          if (
            row?.fixture_id !== fixtureId ||
            row.operation_id !== operationId ||
            typeof row.receipt_json !== "string" ||
            row.receipt_json.length > 65_536
          ) {
            return undefined;
          }
          const value: unknown = parseEvidenceJson(row.receipt_json);
          // SQL absence is retryable. A present row containing JSON null is corrupt.
          return value ?? undefined;
        },
        options,
        expected
      );
    },
  };
}
