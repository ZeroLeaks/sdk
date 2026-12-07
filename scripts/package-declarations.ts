// Turns the declarations `tsc` emitted into `dist/.declarations` into the two
// sets the package publishes: `.d.ts` for the `import` condition and `.d.cts`
// for `require`. `tsc` emits extensionless relative specifiers, which
// `moduleResolution: NodeNext` cannot resolve, so each specifier gets the
// extension of the JavaScript file that set describes. tsup's own declaration
// bundler needs the TypeScript compiler API, which TypeScript 7 does not ship.
import { mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";

const dist = resolve(import.meta.dirname, "../dist");
const emitted = join(dist, ".declarations");
const DECLARATION = /\.d\.ts$/;
const RELATIVE_SPECIFIER =
  /(\bfrom\s*|\bimport\s*\(\s*|\bimport\s+)(["'])(\.{1,2}\/[^"']+)\2/g;
const HAS_EXTENSION = /\.(?:[cm]?js|json)$/;

const withExtension = (source: string, extension: string): string =>
  source.replace(
    RELATIVE_SPECIFIER,
    (match, keyword: string, quote: string, specifier: string) =>
      HAS_EXTENSION.test(specifier)
        ? match
        : `${keyword}${quote}${specifier}${extension}${quote}`
  );

const declarations = (await readdir(emitted, { recursive: true })).filter(
  (file) => DECLARATION.test(file)
);
if (declarations.length === 0) {
  throw new Error(`No declarations were emitted into ${emitted}`);
}

for (const file of declarations) {
  const source = await readFile(join(emitted, file), "utf8");
  const target = join(dist, file);
  await mkdir(dirname(target), { recursive: true });
  await writeFile(target, withExtension(source, ".js"));
  await writeFile(
    target.replace(DECLARATION, ".d.cts"),
    withExtension(source, ".cjs")
  );
}

await rm(emitted, { recursive: true, force: true });
console.info(
  `Wrote ${declarations.length} ESM and ${declarations.length} CommonJS declaration files.`
);
