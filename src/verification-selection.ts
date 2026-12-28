export const MAX_VERIFICATION_CASES = 20;
export const MAX_CASE_KEY_LENGTH = 64;
export const CASE_SELECTION_ERROR = `Provide 1 to ${MAX_VERIFICATION_CASES} nonblank case keys of up to ${MAX_CASE_KEY_LENGTH} characters each, or omit caseKeys to use the default selection.`;

/** An empty filter must never widen a request to every eligible case. */
export function validCaseKeys(keys: unknown): keys is string[] {
  if (
    !Array.isArray(keys) ||
    keys.length < 1 ||
    keys.length > MAX_VERIFICATION_CASES
  ) {
    return false;
  }
  for (const key of keys) {
    if (
      typeof key !== "string" ||
      !key.trim() ||
      key.length > MAX_CASE_KEY_LENGTH
    ) {
      return false;
    }
  }
  return true;
}
