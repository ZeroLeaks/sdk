const zeroWidth = /[\u200B-\u200D\u2060\uFEFF]/g;
const whitespace = /\s+/g;

export function stripZeroWidth(value: string): string {
  return value.replace(zeroWidth, "");
}

/** Compare retained evidence consistently without altering the stored display text. */
export function normalizeEvidenceText(value: string): string {
  return stripZeroWidth(value).toLowerCase().replace(whitespace, " ").trim();
}
