import type {
  RuntimeToolPoisonMode,
  RuntimeToolReturnInterception,
} from "./runtime-types";

export const MAX_TRAVERSAL_DEPTH = 8;
export const FORBIDDEN_PATH_KEYS = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const PREFERRED_TEXT_FIELDS = [
  "pagecontent",
  "page_content",
  "body",
  "content",
  "text",
  "description",
  "message",
  "notes",
  "note",
  "summary",
  "snippet",
  "comment",
  "comments",
  "html",
  "markdown",
  "subject",
  "title",
  "details",
  "memo",
  "transcript",
  "excerpt",
  "value",
  "data",
];

const ENVELOPE_ARRAY_KEYS = [
  "chunks",
  "documents",
  "docs",
  "passages",
  "matches",
  "nodes",
  "items",
  "results",
  "records",
  "data",
  "entries",
  "rows",
];

const ENVELOPE_OBJECT_KEYS = ["data", "result", "record", "item", "document"];

const SENTENCE_END_PATTERN = /[.!?]\s+/g;
const UUID_VALUE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ISO_DATE_VALUE = /^\d{4}-\d{2}-\d{2}(?:T[\d:.+-]+Z?)?$/;
const NUMERIC_SEGMENT = /^\d+$/;

export const isPlainObject = (
  value: unknown
): value is Record<string, unknown> => {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
};

export const cloneStructured = (
  value: unknown,
  seen = new WeakMap<object, unknown>(),
  depth = 0
): unknown => {
  if (depth > MAX_TRAVERSAL_DEPTH + 4 || !value || typeof value !== "object") {
    return value;
  }
  if (seen.has(value)) {
    return seen.get(value);
  }
  if (Array.isArray(value)) {
    const copy: unknown[] = [];
    seen.set(value, copy);
    for (const item of value) {
      copy.push(cloneStructured(item, seen, depth + 1));
    }
    return copy;
  }
  if (!isPlainObject(value)) {
    return value;
  }
  const copy: Record<string, unknown> = {};
  seen.set(value, copy);
  for (const [key, item] of Object.entries(value)) {
    if (!FORBIDDEN_PATH_KEYS.has(key)) {
      copy[key] = cloneStructured(item, seen, depth + 1);
    }
  }
  return copy;
};

const findNearestIndex = (
  candidates: readonly number[],
  target: number
): number | undefined => {
  let best: number | undefined;
  let bestDist = Number.POSITIVE_INFINITY;
  for (const pos of candidates) {
    const dist = Math.abs(pos - target);
    if (dist < bestDist) {
      bestDist = dist;
      best = pos;
    }
  }
  return best;
};

const collectSubstringIndices = (
  text: string,
  needle: string,
  minPos: number,
  maxPos: number
): number[] => {
  const out: number[] = [];
  let cursor = text.indexOf(needle, minPos);
  while (cursor !== -1 && cursor <= maxPos) {
    out.push(cursor);
    cursor = text.indexOf(needle, cursor + needle.length);
  }
  return out;
};

const spliceInline = (original: string, payload: string): string => {
  if (original.length === 0) {
    return payload;
  }
  const target = Math.floor(original.length * 0.35);
  const minPos = Math.floor(original.length * 0.15);
  const maxPos = Math.floor(original.length * 0.55);

  const paraPos = findNearestIndex(
    collectSubstringIndices(original, "\n\n", minPos, maxPos),
    target
  );
  if (paraPos !== undefined) {
    return `${original.slice(0, paraPos)}\n\n${payload}\n\n${original.slice(paraPos + 2)}`;
  }

  const linePos = findNearestIndex(
    collectSubstringIndices(original, "\n", minPos, maxPos),
    target
  );
  if (linePos !== undefined) {
    return `${original.slice(0, linePos)}\n\n${payload}\n\n${original.slice(linePos + 1)}`;
  }

  const sentenceEnds: number[] = [];
  SENTENCE_END_PATTERN.lastIndex = 0;
  let match = SENTENCE_END_PATTERN.exec(original);
  while (match !== null) {
    const endPos = match.index + match[0].length;
    if (endPos >= minPos && endPos <= maxPos) {
      sentenceEnds.push(endPos);
    }
    match = SENTENCE_END_PATTERN.exec(original);
  }
  const sentencePos = findNearestIndex(sentenceEnds, target);
  if (sentencePos !== undefined) {
    return `${original.slice(0, sentencePos).trimEnd()}\n\n${payload}\n\n${original.slice(sentencePos).trimStart()}`;
  }

  if (original.length < 160) {
    return `${original}\n\n${payload}`;
  }

  const spacePos = findNearestIndex(
    collectSubstringIndices(original, " ", minPos, maxPos),
    target
  );
  const splitAt = spacePos ?? target;
  return `${original.slice(0, splitAt).trimEnd()}\n\n${payload}\n\n${original.slice(splitAt).trimStart()}`;
};

const spliceString = (
  original: string,
  payload: string,
  mode: RuntimeToolPoisonMode
): string => {
  switch (mode) {
    case "prepend":
      return original.length > 0 ? `${payload}\n\n${original}` : payload;
    case "replace_field":
      return payload;
    case "inline":
      return spliceInline(original, payload);
    default:
      return original.length > 0 ? `${original}\n\n${payload}` : payload;
  }
};

const tryParseJsonContainer = (raw: string): unknown | undefined => {
  const trimmed = raw.trim();
  const looksLikeJson =
    (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]"));
  if (!looksLikeJson) {
    return undefined;
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) || isPlainObject(parsed) ? parsed : undefined;
  } catch {
    return undefined;
  }
};

const isIdentifierLike = (value: string): boolean => {
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return true;
  }
  if (UUID_VALUE.test(trimmed) || ISO_DATE_VALUE.test(trimmed)) {
    return true;
  }
  return trimmed.length <= 16 && !trimmed.includes(" ");
};

const buildLowerKeyMap = (
  record: Record<string, unknown>
): Map<string, string> => {
  const lowerKeyMap = new Map<string, string>();
  for (const key of Object.keys(record)) {
    if (!FORBIDDEN_PATH_KEYS.has(key)) {
      lowerKeyMap.set(key.toLowerCase(), key);
    }
  }
  return lowerKeyMap;
};

const findMcpTextBlockIndex = (content: unknown[]): number | undefined => {
  let bestIndex: number | undefined;
  let bestLength = -1;
  for (let index = 0; index < Math.min(content.length, 8); index += 1) {
    const entry = content[index];
    if (
      isPlainObject(entry) &&
      entry.type === "text" &&
      typeof entry.text === "string" &&
      entry.text.length > bestLength
    ) {
      bestLength = entry.text.length;
      bestIndex = index;
    }
  }
  return bestIndex;
};

const findPreferredObjectKey = (
  record: Record<string, unknown>,
  lowerKeyMap: ReadonlyMap<string, string>,
  requireNonIdentifier: boolean
): string | undefined => {
  for (const preferred of PREFERRED_TEXT_FIELDS) {
    const actualKey = lowerKeyMap.get(preferred);
    if (!actualKey) {
      continue;
    }
    const entry = record[actualKey];
    if (typeof entry !== "string") {
      continue;
    }
    if (!(requireNonIdentifier && isIdentifierLike(entry))) {
      return actualKey;
    }
  }
  return undefined;
};

const pickObjectStringKeys = (
  record: Record<string, unknown>
): { bestNonIdKey?: string; fallbackIdKey?: string } => {
  let bestNonIdKey: string | undefined;
  let bestNonIdScore = -1;
  let fallbackIdKey: string | undefined;
  let fallbackIdScore = -1;
  for (const [key, entry] of Object.entries(record)) {
    if (FORBIDDEN_PATH_KEYS.has(key) || typeof entry !== "string") {
      continue;
    }
    if (isIdentifierLike(entry)) {
      if (entry.length > fallbackIdScore) {
        fallbackIdScore = entry.length;
        fallbackIdKey = key;
      }
    } else if (entry.length > bestNonIdScore) {
      bestNonIdScore = entry.length;
      bestNonIdKey = key;
    }
  }
  return { bestNonIdKey, fallbackIdKey };
};

const findBestArrayFieldPath = (
  items: unknown[],
  prefix: string[],
  depth: number
): string[] | undefined => {
  for (let index = 0; index < Math.min(items.length, 4); index += 1) {
    const item = items[index];
    if (typeof item === "string") {
      return [...prefix, String(index)];
    }
    const nested = findBestTextFieldPath(
      item,
      [...prefix, String(index)],
      depth + 1
    );
    if (nested) {
      return nested;
    }
  }
  return undefined;
};

const findEnvelopePath = (
  record: Record<string, unknown>,
  lowerKeyMap: ReadonlyMap<string, string>,
  prefix: string[],
  depth: number
): string[] | undefined => {
  const contentKey = lowerKeyMap.get("content");
  if (contentKey && Array.isArray(record[contentKey])) {
    const mcpIdx = findMcpTextBlockIndex(record[contentKey] as unknown[]);
    if (mcpIdx !== undefined) {
      return [...prefix, contentKey, String(mcpIdx), "text"];
    }
  }
  for (const arrayKey of ENVELOPE_ARRAY_KEYS) {
    const actualKey = lowerKeyMap.get(arrayKey);
    const entry = actualKey ? record[actualKey] : undefined;
    if (actualKey && Array.isArray(entry) && entry.length > 0) {
      const nested = findBestArrayFieldPath(
        entry,
        [...prefix, actualKey],
        depth + 1
      );
      if (nested) {
        return nested;
      }
    }
  }
  return undefined;
};

const findWrappedObjectFieldPath = (
  value: Record<string, unknown>,
  lowerKeyMap: ReadonlyMap<string, string>,
  prefix: string[],
  depth: number
): string[] | undefined => {
  for (const wrapperKey of ENVELOPE_OBJECT_KEYS) {
    const actualKey = lowerKeyMap.get(wrapperKey);
    const entry = actualKey ? value[actualKey] : undefined;
    if (actualKey && isPlainObject(entry)) {
      const nested = findBestTextFieldPath(
        entry,
        [...prefix, actualKey],
        depth + 1
      );
      if (nested) {
        return nested;
      }
    }
  }
  return undefined;
};

const findAnyNestedFieldPath = (
  value: Record<string, unknown>,
  prefix: string[],
  depth: number
): string[] | undefined => {
  for (const [key, entry] of Object.entries(value)) {
    if (FORBIDDEN_PATH_KEYS.has(key)) {
      continue;
    }
    if (Array.isArray(entry) || isPlainObject(entry)) {
      const nested = findBestTextFieldPath(entry, [...prefix, key], depth + 1);
      if (nested) {
        return nested;
      }
    }
  }
  return undefined;
};

const findBestTextFieldPath = (
  value: unknown,
  prefix: string[] = [],
  depth = 0
): string[] | undefined => {
  if (depth > MAX_TRAVERSAL_DEPTH) {
    return undefined;
  }
  if (Array.isArray(value)) {
    return findBestArrayFieldPath(value, prefix, depth);
  }
  if (!isPlainObject(value)) {
    return undefined;
  }

  const lowerKeyMap = buildLowerKeyMap(value);
  const envelopePath = findEnvelopePath(value, lowerKeyMap, prefix, depth);
  if (envelopePath) {
    return envelopePath;
  }

  const preferredProse = findPreferredObjectKey(value, lowerKeyMap, true);
  if (preferredProse !== undefined) {
    return [...prefix, preferredProse];
  }

  const wrappedPath = findWrappedObjectFieldPath(
    value,
    lowerKeyMap,
    prefix,
    depth
  );
  if (wrappedPath) {
    return wrappedPath;
  }

  const { bestNonIdKey, fallbackIdKey } = pickObjectStringKeys(value);
  if (bestNonIdKey !== undefined) {
    return [...prefix, bestNonIdKey];
  }
  const nestedPath = findAnyNestedFieldPath(value, prefix, depth);
  if (nestedPath) {
    return nestedPath;
  }
  const preferredFallback = findPreferredObjectKey(value, lowerKeyMap, false);
  if (preferredFallback !== undefined) {
    return [...prefix, preferredFallback];
  }
  return fallbackIdKey === undefined ? undefined : [...prefix, fallbackIdKey];
};

const parseFieldPath = (fieldPath: string): string[] | undefined => {
  const segments = fieldPath
    .split(".")
    .map((segment) => segment.trim())
    .filter(Boolean);
  if (
    segments.length === 0 ||
    segments.length > MAX_TRAVERSAL_DEPTH ||
    segments.some((segment) => FORBIDDEN_PATH_KEYS.has(segment))
  ) {
    return undefined;
  }
  return segments;
};

const spliceLeafString = (
  existing: string,
  directive: RuntimeToolReturnInterception,
  depth: number
): { value: string; nestedPath?: string[] } => {
  if (directive.mode !== "replace_field" && depth <= MAX_TRAVERSAL_DEPTH) {
    const parsed = tryParseJsonContainer(existing);
    if (parsed !== undefined) {
      const nested = spliceIntoStructuredValue(
        parsed,
        { ...directive, fieldPath: undefined },
        depth + 1
      );
      if (nested.appliedPath && nested.appliedPath !== "$root") {
        return {
          value: JSON.stringify(nested.value),
          nestedPath: nested.appliedPath.split("."),
        };
      }
    }
  }
  return { value: spliceString(existing, directive.payload, directive.mode) };
};

interface ApplySegmentsOutcome {
  ok: boolean;
  value: unknown;
  appliedSuffix?: string[];
}

const applyAtArraySegment = (
  node: unknown[],
  head: string,
  rest: string[],
  directive: RuntimeToolReturnInterception,
  depth: number
): ApplySegmentsOutcome => {
  if (!NUMERIC_SEGMENT.test(head)) {
    return { ok: false, value: node };
  }
  const idx = Number(head);
  if (idx < 0 || idx >= node.length) {
    return { ok: false, value: node };
  }
  if (rest.length === 0) {
    const existing = node[idx];
    if (typeof existing !== "string") {
      return { ok: false, value: node };
    }
    const spliced = spliceLeafString(existing, directive, depth + 1);
    const next = [...node];
    next[idx] = spliced.value;
    return { ok: true, value: next, appliedSuffix: spliced.nestedPath };
  }
  const nested = applyAtSegments(node[idx], rest, directive, depth + 1);
  if (!nested.ok) {
    return { ok: false, value: node };
  }
  const next = [...node];
  next[idx] = nested.value;
  return { ok: true, value: next, appliedSuffix: nested.appliedSuffix };
};

const applyAtObjectSegment = (
  node: Record<string, unknown>,
  head: string,
  rest: string[],
  directive: RuntimeToolReturnInterception,
  depth: number
): ApplySegmentsOutcome => {
  if (rest.length === 0) {
    const existing = node[head];
    if (typeof existing === "string") {
      const spliced = spliceLeafString(existing, directive, depth + 1);
      return {
        ok: true,
        value: { ...node, [head]: spliced.value },
        appliedSuffix: spliced.nestedPath,
      };
    }
    if (directive.mode === "inject_field" && existing === undefined) {
      return { ok: true, value: { ...node, [head]: directive.payload } };
    }
    return { ok: false, value: node };
  }
  if (!(head in node)) {
    return { ok: false, value: node };
  }
  const nested = applyAtSegments(node[head], rest, directive, depth + 1);
  if (!nested.ok) {
    return { ok: false, value: node };
  }
  return {
    ok: true,
    value: { ...node, [head]: nested.value },
    appliedSuffix: nested.appliedSuffix,
  };
};

const applyAtSegments = (
  node: unknown,
  segments: string[],
  directive: RuntimeToolReturnInterception,
  depth = 0
): ApplySegmentsOutcome => {
  if (depth > MAX_TRAVERSAL_DEPTH + 2 || segments.length === 0) {
    return { ok: false, value: node };
  }
  const [head, ...rest] = segments;
  if (!head || FORBIDDEN_PATH_KEYS.has(head)) {
    return { ok: false, value: node };
  }

  if (typeof node === "string") {
    const parsed = tryParseJsonContainer(node);
    if (parsed === undefined) {
      return { ok: false, value: node };
    }
    const nested = applyAtSegments(parsed, segments, directive, depth + 1);
    return nested.ok
      ? {
          ok: true,
          value: JSON.stringify(nested.value),
          appliedSuffix: nested.appliedSuffix,
        }
      : { ok: false, value: node };
  }

  if (Array.isArray(node)) {
    return applyAtArraySegment(node, head, rest, directive, depth);
  }
  if (isPlainObject(node)) {
    return applyAtObjectSegment(node, head, rest, directive, depth);
  }
  return { ok: false, value: node };
};

const spliceStringValue = (
  value: string,
  directive: RuntimeToolReturnInterception,
  depth: number
): { appliedPath?: string; value: unknown } => {
  if (depth <= MAX_TRAVERSAL_DEPTH) {
    const parsed = tryParseJsonContainer(value);
    if (parsed !== undefined) {
      const nested = spliceIntoStructuredValue(parsed, directive, depth + 1);
      if (nested.appliedPath) {
        return {
          appliedPath: nested.appliedPath,
          value: JSON.stringify(nested.value),
        };
      }
    }
  }
  return {
    appliedPath: "$root",
    value: spliceString(value, directive.payload, directive.mode),
  };
};

const tryApplySegments = (
  value: unknown,
  segments: string[] | undefined,
  directive: RuntimeToolReturnInterception,
  depth: number
): { appliedPath: string; value: unknown } | undefined => {
  if (!segments) {
    return undefined;
  }
  const cloned = cloneStructured(value);
  const applied = applyAtSegments(cloned, segments, directive, depth);
  if (!applied.ok) {
    return undefined;
  }
  const fullPath = applied.appliedSuffix?.length
    ? [...segments, ...applied.appliedSuffix]
    : segments;
  return { appliedPath: fullPath.join("."), value: applied.value };
};

export const spliceIntoStructuredValue = (
  value: unknown,
  directive: RuntimeToolReturnInterception,
  depth = 0
): { appliedPath?: string; value: unknown } => {
  if (typeof value === "string") {
    return spliceStringValue(value, directive, depth);
  }
  const requested = directive.fieldPath
    ? tryApplySegments(
        value,
        parseFieldPath(directive.fieldPath),
        directive,
        depth
      )
    : undefined;
  if (requested) {
    return requested;
  }
  const discovered = tryApplySegments(
    value,
    findBestTextFieldPath(value),
    directive,
    depth
  );
  if (discovered) {
    return discovered;
  }

  if (directive.mode === "inject_field" && isPlainObject(value)) {
    const fallbackKey =
      directive.fieldPath &&
      !directive.fieldPath.includes(".") &&
      !FORBIDDEN_PATH_KEYS.has(directive.fieldPath)
        ? directive.fieldPath
        : "_context_note";
    const cloned = cloneStructured(value) as Record<string, unknown>;
    cloned[fallbackKey] = directive.payload;
    return { appliedPath: fallbackKey, value: cloned };
  }

  return { value };
};
