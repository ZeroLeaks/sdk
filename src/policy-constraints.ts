/** Shared by offline manifests, the dashboard and the server. Keep this module dependency-free. */
export const REQUEST_RULE_LIMITS = {
  rules: 32,
  grants: 16,
  grantFields: 6,
  title: 140,
  tool: 128,
  field: 80,
  value: 120,
} as const;

const pathPattern = /^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$/;
const forbiddenSegments = new Set(["__proto__", "prototype", "constructor"]);
const unsafeText = /[\p{Cc}\p{Cf}]/u;

export function isPlainPolicyText(text: string): boolean {
  return !unsafeText.test(text);
}

export function isPolicyField(path: string): boolean {
  return (
    path.length <= REQUEST_RULE_LIMITS.field &&
    pathPattern.test(path) &&
    !path.split(".").some((key) => forbiddenSegments.has(key))
  );
}
