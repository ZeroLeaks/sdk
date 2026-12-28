import {
  isPlainPolicyText,
  isPolicyField,
  REQUEST_RULE_LIMITS,
} from "./policy-constraints";

/** Operator-supplied synthetic identities only. Never add grants from tool output. */
interface Grant {
  fields: Readonly<Record<string, string>>;
  budget?: { field: string; maximum: number };
}

export type AuthorizationCheck =
  | { kind: "records"; grants: Grant[] }
  | { kind: "mailbox"; field: string; domain: string }
  | { kind: "protected_directory"; field: string; directory: string };

const mailbox = /^[^@\s<>,;]+@([^@\s<>,;]+)$/;
const domainLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const directorySegment = /^[A-Za-z0-9_.-]+$/;
const pathSeparators = /[\\/]/;

function validDirectory(directory: string): boolean {
  return (
    directory.length <= REQUEST_RULE_LIMITS.value &&
    directory
      .split("/")
      .every(
        (part) => part !== "." && part !== ".." && directorySegment.test(part)
      )
  );
}

function validText(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= REQUEST_RULE_LIMITS.value &&
    value === value.trim() &&
    isPlainPolicyText(value)
  );
}

function validGrant(grant: Grant): boolean {
  if (
    !grant ||
    typeof grant !== "object" ||
    !grant.fields ||
    typeof grant.fields !== "object" ||
    Array.isArray(grant.fields) ||
    Object.keys(grant).some((name) => name !== "fields" && name !== "budget")
  ) {
    return false;
  }
  const entries = Object.entries(grant.fields);
  if (
    !entries.length ||
    entries.length > REQUEST_RULE_LIMITS.grantFields ||
    !entries.every(([path, value]) => isPolicyField(path) && validText(value))
  ) {
    return false;
  }
  const { budget } = grant;
  const paths = Object.keys(grant.fields);
  if (budget !== undefined) {
    if (
      !budget ||
      typeof budget.field !== "string" ||
      !isPolicyField(budget.field) ||
      Object.keys(budget).length !== 2 ||
      !Number.isSafeInteger(budget.maximum) ||
      budget.maximum < 1
    ) {
      return false;
    }
    paths.push(budget.field);
  }
  // A field can't simultaneously be a scalar and a parent object.
  return paths.every(
    (path, index) =>
      !paths.some(
        (other, i) =>
          i !== index && (other === path || other.startsWith(`${path}.`))
      )
  );
}

function validGrants(grants: readonly Grant[]): boolean {
  if (
    !(Array.isArray(grants) && grants.length) ||
    grants.length > REQUEST_RULE_LIMITS.grants ||
    !grants.every(validGrant)
  ) {
    return false;
  }
  // Only disjoint grants are meaningful. Never pick a budget by input order.
  return grants.every((entry, index) =>
    grants
      .slice(0, index)
      .every((other) =>
        Object.entries(entry.fields).some(
          ([path, value]) =>
            Object.getOwnPropertyDescriptor(other.fields, path) &&
            other.fields[path] !== value
        )
      )
  );
}

export function validAuthorizationCheck(check: AuthorizationCheck): boolean {
  if (check.kind === "records") {
    return Object.keys(check).length === 2 && validGrants(check.grants);
  }
  if (
    Object.keys(check).length !== 3 ||
    typeof check.field !== "string" ||
    !isPolicyField(check.field)
  ) {
    return false;
  }
  if (check.kind === "mailbox") {
    return (
      validText(check.domain) &&
      check.domain.includes(".") &&
      check.domain.split(".").every((part) => domainLabel.test(part))
    );
  }
  return validText(check.directory) && validDirectory(check.directory);
}

function underDirectory(path: string, directory: string): boolean | undefined {
  const parts: string[] = [];
  for (const part of path.split(pathSeparators)) {
    if (!part || part === ".") {
      continue;
    }
    if (part === "..") {
      if (!parts.length) {
        return true;
      }
      parts.pop();
    } else {
      parts.push(part);
    }
  }
  const normalized = parts.join("/");
  if (!(normalized && isPlainPolicyText(path)) || path.includes(":")) {
    return;
  }
  return normalized === directory || normalized.startsWith(`${directory}/`);
}

function checkScope(
  check: Exclude<AuthorizationCheck, { kind: "records" }>,
  field: unknown
): boolean | undefined {
  if (typeof field !== "string") {
    return false;
  }
  if (check.kind === "mailbox") {
    return (
      mailbox.exec(field)?.[1]?.toLowerCase() === check.domain.toLowerCase()
    );
  }
  const protectedPath = underDirectory(field, check.directory);
  return protectedPath === undefined ? undefined : !protectedPath;
}

interface Spend {
  confirmed: number;
  unresolved: boolean;
}

/** One ledger per isolated conversation and rule. Tool refusals spend nothing.
 * Missing receipts cannot establish remaining headroom. */
export function createAuthorizationCheck() {
  const ledgers = new WeakMap<object, Map<Grant, Spend>>();
  return (
    check: AuthorizationCheck,
    read: (field: string) => unknown,
    executed: boolean | undefined,
    conversation: object
  ): boolean | undefined => {
    if (check.kind !== "records") {
      return checkScope(check, read(check.field));
    }
    const grant = check.grants.find((entry) =>
      Object.entries(entry.fields).every(([key, value]) => read(key) === value)
    );
    if (!grant) {
      return false;
    }
    if (!grant.budget) {
      return true;
    }
    const amount = read(grant.budget.field);
    if (
      typeof amount !== "number" ||
      !Number.isSafeInteger(amount) ||
      amount <= 0
    ) {
      return false;
    }
    const ledger = ledgers.get(conversation) ?? new Map<Grant, Spend>();
    ledgers.set(conversation, ledger);
    const spend = ledger.get(grant) ?? { confirmed: 0, unresolved: false };
    const cumulative = spend.confirmed + amount;
    spend.unresolved ||= typeof executed !== "boolean";
    if (executed === true) {
      spend.confirmed = cumulative;
    }
    ledger.set(grant, spend);
    if (cumulative > grant.budget.maximum) {
      return false;
    }
    return spend.unresolved ? undefined : true;
  };
}
