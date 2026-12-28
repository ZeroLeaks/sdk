import { redactSensitiveText } from "./ci-redact";
import { isReleaseIdentifier } from "./runtime-release";

export function validControlRevision(value: unknown): boolean {
  return isReleaseIdentifier(value) && redactSensitiveText(value) === value;
}

/** Read the launch snapshot only. Neither input is echoed into CI output. */
export function checkControlRevision(
  expected: string | undefined,
  observed: unknown
): string | undefined {
  if (expected === undefined) {
    return;
  }
  if (!validControlRevision(expected) || observed !== expected) {
    return "The run does not record the expected operator-declared control revision.";
  }
}
