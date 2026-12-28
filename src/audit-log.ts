import type { Transport } from "./transport";

/**
 * One workspace audit event. Every key is always present; a value the event
 * does not have is null. `seq`, `prevHash` and `hash` are null on events
 * recorded before the workspace's hash chain started.
 */
export interface AuditEvent {
  id: string;
  workspaceId: string;
  seq: number | null;
  prevHash: string | null;
  hash: string | null;
  /** Epoch milliseconds. */
  createdAt: number;
  action: string;
  category: string | null;
  actorUserId: string | null;
  actorName: string | null;
  actorEmail: string | null;
  actorRef: string | null;
  actorSalt: string | null;
  targetType: string | null;
  targetId: string | null;
  targetDisplay: string | null;
  targetRef: string | null;
  targetSalt: string | null;
  ipAddress: string | null;
  userAgent: string | null;
  metadata: unknown;
}

/** The last event of a workspace's hash chain. Save it to verify against later. */
export interface AuditChainHead {
  seq: number;
  hash: string;
  lastEventAt: number;
  /** When the first chained event (seq 1) was recorded. */
  startedAt: number;
}

export interface AuditEventListOptions {
  /** `nextCursor` from the previous page. Keep the same filters. */
  cursor?: string;
  /** 1 to 1000, default 100. */
  limit?: number;
  /** Only events recorded at or after this time. */
  from?: Date | number | string;
  /** Only events recorded before this time. */
  to?: Date | number | string;
  category?: string;
  /** One action, such as `member.removed`. Takes precedence over `category`. */
  action?: string;
  /** Newest first (`desc`) unless set to `asc`. */
  order?: "asc" | "desc";
  signal?: AbortSignal;
}

export interface AuditEventListResponse {
  events: AuditEvent[];
  hasMore: boolean;
  nextCursor: string | null;
  /** Null until the workspace has a chained event. */
  head: AuditChainHead | null;
}

export interface AuditChainBreak {
  kind: string;
  /** One sentence saying what the break is. */
  description: string;
  seq?: number;
  eventId?: string;
  fromSeq?: number;
  toSeq?: number;
}

/** A range the retention job removed and signed off with a checkpoint. */
export interface AuditChainAnchor {
  fromSeq: number;
  toSeq: number;
  hash: string;
  removedAt: number;
  auditLogDays: number;
  policySource: "workspace" | "default";
}

export interface AuditVerification {
  /**
   * `not_started`: the workspace has no chained events yet. `incomplete`:
   * the request budget ran out; call `verify` again with `cursor`.
   */
  status: "ok" | "broken" | "not_started" | "incomplete";
  /** Events whose hash was recomputed. */
  checked: number;
  /** Events whose actor or target a deleted account's pseudonym replaced. */
  redacted: number;
  /** The oldest chained event still stored. */
  firstSeq?: number;
  firstEventAt?: number;
  cursor: string | null;
  break: AuditChainBreak | null;
  anchors: AuditChainAnchor[];
  head: AuditChainHead | null;
  /** Events from before the chain started are still stored, outside it. */
  unchainedBefore: boolean;
  /**
   * How `knownHead` compares with the log. `removed`: retention has removed
   * that event, so it can no longer be compared.
   */
  known: "match" | "mismatch" | "removed" | null;
  verifiedAt: number;
}

export interface AuditVerifyOptions {
  /**
   * A head saved earlier (`seq` and `hash`). Without one, a log rewritten
   * end to end is self-consistent and passes.
   */
  knownHead?: Pick<AuditChainHead, "seq" | "hash">;
  /** `cursor` of an earlier `incomplete` result. */
  cursor?: string;
  /**
   * How many requests one call may make. Each checks up to 20,000 events.
   * Default 10.
   */
  maxRequests?: number;
  signal?: AbortSignal;
}

const DEFAULT_VERIFY_REQUESTS = 10;

const timeParam = (
  value: Date | number | string | undefined
): number | string | undefined =>
  value instanceof Date ? value.toISOString() : value;

/**
 * A workspace's audit log. The API key's owner must be an owner or admin of
 * the workspace, and its plan must include the audit log. Each `list` request
 * is itself recorded in the log as `audit_log.read`.
 */
export class AuditLogApi {
  private readonly transport: Transport;

  constructor(transport: Transport) {
    this.transport = transport;
  }

  /** One page of events, newest first unless `order` is `asc`. */
  list(
    workspaceId: string,
    options: AuditEventListOptions = {}
  ): Promise<AuditEventListResponse> {
    const { signal, from, to, ...filters } = options;
    return this.transport.request("/api/v1/audit-events", {
      query: {
        workspaceId,
        ...filters,
        from: timeParam(from),
        to: timeParam(to),
      },
      signal,
    });
  }

  /**
   * Recomputes the workspace's hash chain on the server and reports the first
   * break. Follows the server's cursor for up to `maxRequests` requests and
   * folds them into one result; a longer log returns `incomplete` with the
   * `cursor` to continue from.
   */
  async verify(
    workspaceId: string,
    options: AuditVerifyOptions = {}
  ): Promise<AuditVerification> {
    const maxRequests = Math.max(
      1,
      options.maxRequests ?? DEFAULT_VERIFY_REQUESTS
    );
    let cursor = options.cursor;
    let folded: AuditVerification | undefined;
    for (let requests = 0; requests < maxRequests; requests++) {
      const part = await this.transport.request<AuditVerification>(
        "/api/v1/audit-events/verify",
        {
          query: {
            workspaceId,
            cursor,
            knownSeq: options.knownHead?.seq,
            knownHash: options.knownHead?.hash,
          },
          signal: options.signal,
        }
      );
      folded = folded
        ? {
            ...part,
            checked: folded.checked + part.checked,
            redacted: folded.redacted + part.redacted,
            anchors: [...folded.anchors, ...part.anchors],
            firstSeq: folded.firstSeq ?? part.firstSeq,
            firstEventAt: folded.firstEventAt ?? part.firstEventAt,
            known: part.known ?? folded.known,
          }
        : part;
      if (!(part.status === "incomplete" && part.cursor)) {
        break;
      }
      cursor = part.cursor;
    }
    return folded as AuditVerification;
  }
}
