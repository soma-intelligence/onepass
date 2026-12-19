// UX bench extension driver (launcher):
//
//   node --experimental-strip-types extension/e2e/ux-driver.ts --run <runDir> --port 47950 [--headless]
//
// The e2e helpers are written for Playwright's own TypeScript loader (extensionless imports,
// enums), which plain Node cannot run. This file only bundles ux-driver-core.ts with esbuild
// (already a dev dependency) next to itself, so every `import.meta.url` path of the helpers
// still resolves, then imports the bundle. Everything real is in ux-driver-core.ts.
import { rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const here = fileURLToPath(new URL("./", import.meta.url));
const out = `${here}.ux-driver.${process.pid}.mjs`;
const drop = () => rmSync(out, { force: true });
process.on("exit", drop);
await build({
  entryPoints: [`${here}ux-driver-core.ts`],
  outfile: out,
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node22",
  logLevel: "error",
  // Resolved at run time from extension/node_modules (the Chromium driver, native addons).
  external: ["@playwright/test", "playwright-core", "esbuild", "fsevents"],
  banner: { js: 'import { createRequire as __cr } from "node:module"; const require = __cr(import.meta.url);' },
});
const { main } = (await import(out)) as { main: (argv: string[]) => Promise<void> };
// The module is loaded: the file can go (a running process does not need it).
drop();
await main(process.argv.slice(2));
