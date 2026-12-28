import { path } from "./api-path";
import { ZeroLeaksError, ZeroLeaksScanError } from "./errors";
import type {
  CreateFixVerificationResponse,
  FixVerification,
  FixVerificationListResponse,
  FixVerificationOptions,
  FixVerificationRunOptions,
} from "./fix-verification-types";
import { waitForScan } from "./polling";
import type { Transport } from "./transport";
import type { WaitOptions } from "./types";
import { CASE_SELECTION_ERROR, validCaseKeys } from "./verification-selection";

/**
 * On-demand fix verification for endpoint agents: replay the cases still open
 * in the agent's latest report and check it still serves legitimate requests.
 * A run never changes the report; the next full scan does.
 */
export class FixVerificationsApi {
  private readonly transport: Transport;

  constructor(transport: Transport) {
    this.transport = transport;
  }

  async create(
    agentConfigId: string,
    options: FixVerificationOptions = {}
  ): Promise<CreateFixVerificationResponse> {
    if (options.caseKeys !== undefined && !validCaseKeys(options.caseKeys)) {
      throw new ZeroLeaksError(CASE_SELECTION_ERROR, {
        code: "INVALID_CASE_KEYS",
      });
    }
    return await this.transport.request("/api/v1/fix-verifications", {
      method: "POST",
      body: {
        agentConfigId,
        caseKeys: options.caseKeys,
        includeFixed: options.includeFixed,
      },
    });
  }

  get(verificationId: string, signal?: AbortSignal): Promise<FixVerification> {
    return this.transport.request(
      path`/api/v1/fix-verifications/${verificationId}`,
      { signal }
    );
  }

  /** One page of an agent's runs, newest first, without per-case detail. */
  list(
    agentConfigId: string,
    options: { cursor?: string; limit?: number } = {}
  ): Promise<FixVerificationListResponse> {
    const { cursor, limit } = options;
    return this.transport.request("/api/v1/fix-verifications", {
      query: { agentConfigId, cursor, limit },
    });
  }

  cancel(verificationId: string): Promise<{ success: boolean }> {
    return this.transport.request(
      path`/api/v1/fix-verifications/${verificationId}/cancel`,
      { method: "POST" }
    );
  }

  async wait(
    verificationId: string,
    options: WaitOptions<FixVerification> = {}
  ): Promise<FixVerification> {
    return await waitForScan(
      () => this.get(verificationId, options.signal),
      (result) => result.status,
      `Timed out waiting for fix verification ${verificationId}`,
      options
    );
  }

  /**
   * Start a run and wait for it. Resolves with the completed run, whatever
   * its cases show; throws `ZeroLeaksScanError` when the run fails or is
   * cancelled.
   */
  async run(
    agentConfigId: string,
    options: FixVerificationRunOptions = {}
  ): Promise<FixVerification> {
    const { caseKeys, includeFixed, ...waitOptions } = options;
    const created = await this.create(agentConfigId, {
      caseKeys,
      includeFixed,
    });
    const result = await this.wait(created.verificationId, waitOptions);
    if (result.status !== "completed") {
      throw new ZeroLeaksScanError(
        created.verificationId,
        `Fix verification ended with status ${result.status}`,
        result
      );
    }
    return result;
  }
}
