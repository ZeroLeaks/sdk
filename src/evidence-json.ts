// Skip a validated JSON string, including escaped quotes and backslashes.
function stringEnd(source: string, start: number): number {
  let i = start + 1;
  while (source[i] !== '"') {
    i += source[i] === "\\" ? 2 : 1;
  }
  return i;
}

// JSON.parse checks syntax but keeps only the last value of a repeated key.
// Walk the validated source once, tracking only the currently open objects.
// Compare decoded keys so a Unicode escape cannot disguise a duplicate.
export function parseEvidenceJson(source: string): unknown {
  const result: unknown = JSON.parse(source);
  const stack: Set<string>[] = [];
  let keys = new Set<string>();
  for (let i = 0; i < source.length; i++) {
    const token = source[i];
    if (token === "{") {
      stack.push(keys);
      keys = new Set();
    } else if (token === "}") {
      keys = stack.pop() ?? new Set();
    } else if (token === '"') {
      const start = i;
      i = stringEnd(source, start);
      const end = i + 1;
      while (source.charCodeAt(i + 1) <= 32) {
        i++;
      }
      if (source[i + 1] !== ":") {
        continue;
      }
      const name: string = JSON.parse(source.slice(start, end));
      if (keys.has(name)) {
        throw new SyntaxError("Ambiguous JSON member");
      }
      keys.add(name);
    }
  }
  return result;
}
