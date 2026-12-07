import { ZeroLeaksError } from "./errors";

/**
 * A request path whose interpolated values are still separate from the
 * literal parts, so each one can be encoded as a single path segment.
 */
export class ApiPath {
  readonly literals: readonly string[];
  readonly values: readonly unknown[];

  constructor(literals: readonly string[], values: readonly unknown[]) {
    this.literals = literals;
    this.values = values;
  }
}

/** Tag for request paths, used as path`/api/v1/scans/${id}`: every `${value}` becomes one encoded path segment. */
export const path = (
  literals: TemplateStringsArray,
  ...values: unknown[]
): ApiPath => new ApiPath(literals, values);

const encodeSegment = (value: unknown): string => {
  const segment = typeof value === "string" ? value : "";
  // URL parsers resolve `.` and `..` even when percent-encoded, and an empty
  // segment addresses the collection instead of one resource.
  if (segment === "" || segment === "." || segment === "..") {
    throw new ZeroLeaksError(
      "A resource ID must be a non-empty string other than '.' or '..'.",
      { code: "INVALID_RESOURCE_ID" }
    );
  }
  return encodeURIComponent(segment);
};

export const resolveApiPath = (path: string | ApiPath): string => {
  if (typeof path === "string") {
    return path;
  }
  let resolved = path.literals[0] ?? "";
  for (const [index, value] of path.values.entries()) {
    resolved += `${encodeSegment(value)}${path.literals[index + 1] ?? ""}`;
  }
  return resolved;
};
