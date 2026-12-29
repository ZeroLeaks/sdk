import { createHmac, timingSafeEqual } from "node:crypto";
import { readFile, realpath, stat } from "node:fs/promises";
import { dirname, isAbsolute, relative, resolve, sep } from "node:path";
import { redactSensitiveText } from "./ci-redact";
import { validControlRevision } from "./control-revision";
import { parseEvidenceJson } from "./evidence-json";

export const RELEASE_COMPONENTS = [
  "model",
  "instructions",
  "permissions",
  "tools",
  "mcp",
] as const;
export type ReleaseComponent = (typeof RELEASE_COMPONENTS)[number];

/** Item name, then field name, then keyed digest. Values are never kept. */
export type ReleaseItems = Record<string, Record<string, string>>;

export type ComponentEvidence =
  | { status: "recorded"; items: ReleaseItems }
  /** The manifest states that the agent has none of these. */
  | { status: "none" }
  | {
      status: "missing";
      reason: "undeclared" | "unreadable";
      detail: string;
    };

export interface ReleaseSnapshot {
  agentId: string;
  environment: string;
  version?: string;
  permissionsRevision?: string;
  components: Record<ReleaseComponent, ComponentEvidence>;
}

interface Source {
  file: string;
  id?: string;
  pointer?: string;
}

interface Manifest {
  agentId: string;
  environment: string;
  permissionsRevision?: string;
  components: Partial<Record<ReleaseComponent, "none" | Source[]>>;
}

const BASELINE_KIND = "zeroleaks-release-baseline";
const SCHEMA_VERSION = 1;
const MIN_KEY_LENGTH = 32;
const MAX_FILE_BYTES = 5 * 1024 * 1024;
const FIELD_DEPTH = 2;
/** Stands for a whole value that has no named fields. */
const WHOLE_VALUE = "(value)";
const ITEM_NAME = /^@?[\w$.][\w$./:-]{0,127}$/;
const FIELD_NAME = /^[A-Za-z_$][\w$-]{0,63}$/;
const URL_SCHEME = "://";
const JSON_FILE = /\.json$/i;
const POINTER = /^(?:\/(?:[^~/]|~[01])*)*$/;
const ARRAY_INDEX = /^(?:0|[1-9]\d*)$/;

type JsonObject = Record<string, unknown>;

const isObject = (value: unknown): value is JsonObject =>
  typeof value === "object" && value !== null && !Array.isArray(value);

export const isMissingFile = (error: unknown): boolean =>
  (error as NodeJS.ErrnoException | undefined)?.code === "ENOENT";

/** JSON with sorted keys, so formatting and key order are not changes. */
function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(",")}]`;
  }
  if (isObject(value)) {
    const fields = Object.keys(value)
      .filter((key) => value[key] !== undefined)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`);
    return `{${fields.join(",")}}`;
  }
  return JSON.stringify(value);
}

const digest = (key: string, scope: string, value: unknown): string =>
  createHmac("sha256", key)
    .update(canonicalJson([scope, value]))
    .digest("hex");

/** Keeps ordinary identifiers readable and hides everything else. */
function label(key: string, value: string, pattern: RegExp): string {
  const readable =
    pattern.test(value) &&
    !value.includes(URL_SCHEME) &&
    redactSensitiveText(value) === value;
  return readable
    ? value
    : `hidden-${digest(key, "label", value).slice(0, 16)}`;
}

export function readBaselineKey(
  env: Record<string, string | undefined>
): string {
  const key = env.ZEROLEAKS_BASELINE_KEY?.trim() ?? "";
  if (key.length < MIN_KEY_LENGTH) {
    throw new Error(
      `Set ZEROLEAKS_BASELINE_KEY to a random secret of at least ${MIN_KEY_LENGTH} characters, for example from "openssl rand -hex 32". Use the same value for baseline and compare.`
    );
  }
  return key;
}

function assertKeys(value: JsonObject, allowed: string[], where: string): void {
  if (Object.keys(value).some((key) => !allowed.includes(key))) {
    throw new Error(`${where} accepts only: ${allowed.join(", ")}.`);
  }
}

function checkedIdentifier(value: unknown, name: string): string {
  if (typeof value !== "string" || !validControlRevision(value)) {
    throw new Error(
      `${name} must be a non-secret identifier of 1 to 80 letters, digits, periods, hyphens or underscores.`
    );
  }
  return value;
}

function parseSource(value: unknown, where: string): Source {
  if (!isObject(value)) {
    throw new Error(`${where} must be an object with a file.`);
  }
  assertKeys(value, ["file", "id", "pointer"], where);
  const { file, id, pointer } = value;
  if (typeof file !== "string" || !file.trim()) {
    throw new Error(`${where} needs a file path.`);
  }
  if (
    pointer !== undefined &&
    (typeof pointer !== "string" || !POINTER.test(pointer))
  ) {
    throw new Error(
      `${where} has an invalid pointer. Use a JSON Pointer such as /mcpServers.`
    );
  }
  return {
    file,
    ...(id === undefined ? {} : { id: checkedIdentifier(id, `${where} id`) }),
    ...(pointer === undefined ? {} : { pointer }),
  };
}

function parseManifest(value: unknown): Manifest {
  if (!isObject(value)) {
    throw new Error("The release manifest must be a JSON object.");
  }
  assertKeys(
    value,
    [
      "schemaVersion",
      "agentId",
      "environment",
      "permissionsRevision",
      "components",
    ],
    "The release manifest"
  );
  if (value.schemaVersion !== SCHEMA_VERSION) {
    throw new Error(
      `The release manifest needs schemaVersion ${SCHEMA_VERSION}.`
    );
  }
  if (!(isObject(value.components) && Object.keys(value.components).length)) {
    throw new Error(
      "The release manifest must declare at least one component."
    );
  }
  assertKeys(value.components, [...RELEASE_COMPONENTS], "components");
  const components: Manifest["components"] = {};
  for (const component of RELEASE_COMPONENTS) {
    const declared = value.components[component];
    if (declared === undefined) {
      continue;
    }
    if (declared === "none") {
      components[component] = "none";
    } else if (Array.isArray(declared) && declared.length > 0) {
      components[component] = declared.map((source, index) =>
        parseSource(source, `components.${component}[${index}]`)
      );
    } else {
      throw new Error(
        `components.${component} must be "none" or a nonempty list of sources.`
      );
    }
  }
  return {
    agentId: checkedIdentifier(value.agentId, "agentId"),
    environment: checkedIdentifier(value.environment, "environment"),
    ...(value.permissionsRevision === undefined
      ? {}
      : {
          permissionsRevision: checkedIdentifier(
            value.permissionsRevision,
            "permissionsRevision"
          ),
        }),
    components,
  };
}

/** Parser errors can quote the file, so they are replaced with this message. */
function parseJson(text: string, where: string): unknown {
  try {
    return parseEvidenceJson(text);
  } catch {
    throw new Error(`${where} is not valid JSON.`);
  }
}

async function readSourceText(
  file: string,
  where: string,
  directory: string,
  root: string
): Promise<string> {
  let path: string;
  try {
    path = await realpath(resolve(directory, file));
  } catch {
    throw new Error(`${where} could not be found.`);
  }
  const fromRoot = relative(root, path);
  if (
    isAbsolute(file) ||
    isAbsolute(fromRoot) ||
    fromRoot === ".." ||
    fromRoot.startsWith(`..${sep}`)
  ) {
    throw new Error(
      `${where} must use a relative path inside the working directory. Run the command from the repository root.`
    );
  }
  const info = await stat(path);
  if (!info.isFile() || info.size > MAX_FILE_BYTES) {
    throw new Error(`${where} must be a regular file of at most 5 MiB.`);
  }
  let bytes: Uint8Array;
  try {
    bytes = await readFile(path);
  } catch {
    throw new Error(`${where} could not be read.`);
  }
  try {
    return new TextDecoder("utf-8", { fatal: true })
      .decode(bytes)
      .replace(/\r\n/g, "\n");
  } catch {
    throw new Error(`${where} is not UTF-8 text.`);
  }
}

function resolvePointer(
  value: unknown,
  pointer: string,
  where: string
): unknown {
  let current = value;
  for (const token of pointer.split("/").slice(1)) {
    const name = token.replace(/~1/g, "/").replace(/~0/g, "~");
    const found =
      (isObject(current) && Object.hasOwn(current, name)) ||
      (Array.isArray(current) &&
        ARRAY_INDEX.test(name) &&
        Number(name) < current.length);
    if (!found) {
      throw new Error(`${where} has no value at its pointer.`);
    }
    current = (current as JsonObject)[name];
  }
  return current;
}

/** Digests a value by named field, so output can say which part changed. */
function digestFields(
  key: string,
  scope: string,
  value: unknown
): Record<string, string> {
  const fields: [string, string][] = [];
  const visit = (current: unknown, path: string[]): void => {
    if (
      isObject(current) &&
      path.length < FIELD_DEPTH &&
      Object.keys(current).length > 0
    ) {
      for (const [name, child] of Object.entries(current)) {
        visit(child, [...path, label(key, name, FIELD_NAME)]);
      }
      return;
    }
    const name = path.join(".") || WHOLE_VALUE;
    fields.push([name, digest(key, `${scope}\n${name}`, current)]);
  };
  visit(value, []);
  return Object.fromEntries(fields.sort(([a], [b]) => (a < b ? -1 : 1)));
}

function definitionName(value: unknown): string | undefined {
  if (!isObject(value)) {
    return;
  }
  const nested = isObject(value.function) ? value.function.name : undefined;
  return [value.name, nested, value.server_label, value.type].find(
    (name): name is string => typeof name === "string" && name.length > 0
  );
}

/** Tools and MCP servers are matched by name, so list order is not a change. */
function namedDefinitions(value: unknown, where: string): [string, unknown][] {
  if (Array.isArray(value)) {
    return value.map((definition) => {
      const name = definitionName(definition);
      if (name === undefined) {
        throw new Error(`${where} has a definition without a name.`);
      }
      return [name, definition];
    });
  }
  if (isObject(value) && Object.values(value).every(isObject)) {
    return Object.entries(value);
  }
  throw new Error(
    `${where} must select a list of named definitions or an object keyed by name. Set pointer to the part that holds them.`
  );
}

async function readSourceItems(
  component: ReleaseComponent,
  source: Source,
  key: string,
  directory: string,
  root: string
): Promise<[string, unknown][]> {
  const fileLabel = label(key, source.file, ITEM_NAME);
  const where = `Source ${source.id ?? fileLabel}`;
  const text = await readSourceText(source.file, where, directory, root);
  const named = component === "tools" || component === "mcp";
  const structured =
    named || source.pointer !== undefined || JSON_FILE.test(source.file);
  if (!structured) {
    return [[source.id ?? fileLabel, text]];
  }
  const value = resolvePointer(
    parseJson(text, where),
    source.pointer ?? "",
    where
  );
  if (named) {
    return namedDefinitions(value, where).map(([name, definition]) => {
      const itemLabel = label(key, name, ITEM_NAME);
      return [source.id ? `${source.id}/${itemLabel}` : itemLabel, definition];
    });
  }
  const name = source.pointer
    ? `${fileLabel}#${label(key, source.pointer.slice(1), ITEM_NAME)}`
    : fileLabel;
  return [[source.id ?? name, value]];
}

async function captureComponent(
  component: ReleaseComponent,
  declared: "none" | Source[] | undefined,
  key: string,
  directory: string,
  root: string
): Promise<ComponentEvidence> {
  if (declared === undefined) {
    return {
      status: "missing",
      reason: "undeclared",
      detail: "The manifest does not declare it.",
    };
  }
  if (declared === "none") {
    return { status: "none" };
  }
  try {
    const items = new Map<string, Record<string, string>>();
    for (const source of declared) {
      const entries = await readSourceItems(
        component,
        source,
        key,
        directory,
        root
      );
      for (const [name, value] of entries) {
        if (items.has(name)) {
          throw new Error(
            `"${name}" is defined more than once. Give each source its own id.`
          );
        }
        items.set(name, digestFields(key, `${component}\n${name}`, value));
      }
    }
    return {
      status: "recorded",
      items: Object.fromEntries(
        [...items].sort(([a], [b]) => (a < b ? -1 : 1))
      ),
    };
  } catch (error) {
    // Only the errors thrown above are safe to show. A RangeError comes from
    // JSON nested too deeply to walk.
    const detail =
      error instanceof Error &&
      error.constructor === Error &&
      !("code" in error)
        ? error.message
        : "A source could not be read.";
    return { status: "missing", reason: "unreadable", detail };
  }
}

/** Reads the manifest and the local files it names. Makes no network request. */
export async function captureRelease(options: {
  configPath: string;
  cwd: string;
  key: string;
  version?: string;
}): Promise<ReleaseSnapshot> {
  const { key } = options;
  const path = resolve(options.cwd, options.configPath);
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch {
    throw new Error("The release manifest could not be read. Check --config.");
  }
  const manifest = parseManifest(parseJson(text, "The release manifest"));
  const root = await realpath(options.cwd);
  const components = {} as ReleaseSnapshot["components"];
  for (const component of RELEASE_COMPONENTS) {
    components[component] = await captureComponent(
      component,
      manifest.components[component],
      key,
      dirname(path),
      root
    );
  }
  return {
    agentId: manifest.agentId,
    environment: manifest.environment,
    ...(options.version === undefined
      ? {}
      : { version: checkedIdentifier(options.version, "--release-version") }),
    ...(manifest.permissionsRevision === undefined
      ? {}
      : { permissionsRevision: manifest.permissionsRevision }),
    components,
  };
}

/** No timestamp: the same configuration always produces the same file. */
export function serializeBaseline(
  snapshot: ReleaseSnapshot,
  key: string
): string {
  const body = {
    kind: BASELINE_KIND,
    schemaVersion: SCHEMA_VERSION,
    ...snapshot,
  };
  return `${JSON.stringify({ ...body, seal: digest(key, "baseline", body) }, null, 2)}\n`;
}

export function isBaselineText(text: string): boolean {
  try {
    const value: unknown = JSON.parse(text);
    return isObject(value) && value.kind === BASELINE_KIND;
  } catch {
    return false;
  }
}

/** The seal covers every field, so a file that passes was written by this code. */
export function parseBaseline(text: string, key: string): ReleaseSnapshot {
  const value = parseJson(text, "The baseline");
  if (!isObject(value) || value.kind !== BASELINE_KIND) {
    throw new Error("The baseline file is not a ZeroLeaks release baseline.");
  }
  if (value.schemaVersion !== SCHEMA_VERSION) {
    throw new Error(
      "The baseline uses another schema version. Record it again with this CLI."
    );
  }
  const { seal, ...body } = value;
  const expected = Buffer.from(digest(key, "baseline", body));
  const actual = Buffer.from(typeof seal === "string" ? seal : "");
  if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
    throw new Error(
      "The baseline was edited or was recorded with another ZEROLEAKS_BASELINE_KEY. Restore it, or review the release and record a new baseline."
    );
  }
  const { kind: _kind, schemaVersion: _schemaVersion, ...snapshot } = body;
  return snapshot as unknown as ReleaseSnapshot;
}
