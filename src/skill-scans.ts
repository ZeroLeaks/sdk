import { path } from "./api-path";
import { ZeroLeaksScanError } from "./errors";
import { listQuery, type SkillScanListOptions } from "./list-options";
import { waitForScan } from "./polling";
import type { Transport } from "./transport";
import type {
  ArchiveScanOptions,
  CreateSkillScanRequest,
  CreateSkillScanResponse,
  SkillScanListResponse,
  SkillScanResult,
  WaitOptions,
} from "./types";

// A synchronous skill scan answers when the scan ends, so its request waits
// as long as a poll would.
const DEFAULT_WAIT_TIMEOUT_MS = 30 * 60 * 1000;

export class SkillScansApi {
  private readonly transport: Transport;

  constructor(transport: Transport) {
    this.transport = transport;
  }

  create(
    input: CreateSkillScanRequest
  ): Promise<CreateSkillScanResponse | Record<string, unknown>> {
    return this.transport.request("/api/v1/skill-scans", {
      method: "POST",
      body: input,
      timeoutMs:
        input.delivery === "sync"
          ? (input.timeoutMs ?? DEFAULT_WAIT_TIMEOUT_MS)
          : undefined,
    });
  }

  uploadArchive(
    archive: Blob | ArrayBuffer | Uint8Array,
    options: ArchiveScanOptions = {}
  ): Promise<CreateSkillScanResponse | Record<string, unknown>> {
    const formData = new FormData();
    const blobPart =
      archive instanceof Uint8Array ? Uint8Array.from(archive).buffer : archive;
    const blob = archive instanceof Blob ? archive : new Blob([blobPart]);
    formData.set("archive", blob, options.fileName ?? "skill.zip");

    for (const [key, value] of Object.entries(options)) {
      if (key !== "fileName" && value !== undefined) {
        formData.set(key, String(value));
      }
    }

    return this.transport.request("/api/v1/skill-scans", {
      method: "POST",
      formData,
      timeoutMs:
        options.delivery === "sync"
          ? (options.timeoutMs ?? DEFAULT_WAIT_TIMEOUT_MS)
          : undefined,
    });
  }

  cancel(scanId: string): Promise<{ success: boolean }> {
    return this.transport.request(path`/api/v1/skill-scans/${scanId}/cancel`, {
      method: "POST",
    });
  }

  get(scanId: string, signal?: AbortSignal): Promise<SkillScanResult> {
    return this.transport.request(path`/api/v1/skill-scans/${scanId}`, {
      signal,
    });
  }

  /** Takes an options object; a bare limit still works. */
  list(
    options?: SkillScanListOptions | number
  ): Promise<SkillScanListResponse> {
    return this.transport.request("/api/v1/skill-scans", {
      query: listQuery(options, "limit", ["cursor", "limit"]),
    });
  }

  async wait(
    scanId: string,
    options: WaitOptions<SkillScanResult> = {}
  ): Promise<SkillScanResult> {
    return await waitForScan(
      () => this.get(scanId, options.signal),
      (result) => result.status,
      `Timed out waiting for skill scan ${scanId}`,
      options
    );
  }

  async run(
    input: Omit<CreateSkillScanRequest, "delivery">,
    options: WaitOptions<SkillScanResult> = {}
  ): Promise<SkillScanResult> {
    const created = (await this.create({
      ...input,
      delivery: "async",
    })) as CreateSkillScanResponse;
    const result = await this.wait(created.scanId, options);
    if (result.status !== "completed") {
      throw new ZeroLeaksScanError(
        created.scanId,
        `Skill scan ended with status ${result.status}`,
        result
      );
    }
    return result;
  }
}
