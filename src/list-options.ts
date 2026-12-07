/** Options for `agentConfigs.list`. */
export interface AgentConfigListOptions {
  workspaceId?: string;
}

/**
 * Options for `agentScans.list`. Without a cursor the list returns the most
 * recent scans: 100 by default, at most 200. Pass a response's `nextCursor`
 * as `cursor` for the page of older scans.
 */
export interface AgentScanListOptions {
  cursor?: string;
  limit?: number;
  workspaceId?: string;
}

/**
 * Options for `runtimeScans.list`. Without a cursor the list returns the most
 * recent scans: 50 by default, at most 100. Pass a response's `nextCursor` as
 * `cursor` for the page of older scans.
 */
export interface RuntimeScanListOptions {
  cursor?: string;
  limit?: number;
  workspaceId?: string;
}

/**
 * Options for `skillScans.list`. Without a cursor the list returns the most
 * recent scans: 20 by default, at most 100. Pass a response's `nextCursor` as
 * `cursor` for the page of older scans.
 */
export interface SkillScanListOptions {
  cursor?: string;
  limit?: number;
}

/**
 * What a paged list returns beside its rows. A page can hold fewer rows than
 * `limit` while `hasMore` is true; follow `nextCursor` until `hasMore` is
 * false. Both are absent from an API that predates paging on that list.
 */
export interface ListPage {
  /** Pass as `cursor` for the page of older rows; null on the last page. */
  nextCursor?: string | null;
  hasMore?: boolean;
}

type ListQuery = Record<string, string | number | undefined>;

const pick = (options: object, keys: readonly string[]): ListQuery => {
  const query: ListQuery = {};
  for (const key of keys) {
    const value = (options as Record<string, unknown>)[key];
    if (typeof value === "string" || typeof value === "number") {
      query[key] = value;
    }
  }
  return query;
};

/**
 * Builds a list query from an options object or from the single positional
 * argument older SDK versions took (`positional` names the field it filled).
 * Only the named `keys` are sent, so a stray property never reaches the API.
 */
export const listQuery = <Options extends object>(
  input: Options | string | number | undefined,
  positional: keyof Options & string,
  keys: readonly (keyof Options & string)[]
): ListQuery => {
  if (input === undefined || input === null) {
    return {};
  }
  if (typeof input === "object") {
    return pick(input, keys);
  }
  return { [positional]: input };
};
