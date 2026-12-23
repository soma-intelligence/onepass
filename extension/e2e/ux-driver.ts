// UX bench extension driver (launcher):
//
//   node --experimental-strip-types extension/e2e/ux-driver.ts --run <runDir> --port 47950 [--headless]
//
// The e2e helpers are written for Playwright's own TypeScript loader (extensionless imports,
// enums), which plain Node cannot run. This file only bundles ux-driver-core.ts with esbuild
// (already a dev dependency) next to itself, so every `import.meta.url` path of the helpers
// still resolves, then imports the bundle. Everything real is in ux-driver-core.ts.
// Command API (JSON in, JSON out; POST needs `Content-Type: application/json`, any `Origin`
// header is refused; errors are `{error}` with 4xx/5xx):
//   POST /goto     {url}                      open a page (only the fictional test sites answer)
//   GET  /snapshot                            {url, title, snapshot, frames[]}: ARIA tree of the page
//                                             and of the extension frames (menu, overlay, save)
//   POST /click    {selector, frame?}         click an element
//   POST /type     {selector, text, frame?}   click the field, then type with real keystrokes
//   POST /key      {combo}                    press a key or combo: "Tab", "ArrowDown", "Meta+Shift+L"
//   POST /shot     {file}                     PNG under <run>/shots (a name like "login.png")
//   POST /popup    {}                         open the extension popup as the active page
//   GET  /health                              {ok}
// `frame` ("menu" | "overlay" | "save") aims the selector at that extension frame, not the page.
//
// Selectors are Playwright selectors. The snapshot lists roles and accessible names, so prefer:
//   role=button[name="Se connecter"]    role=textbox[name="Adresse e-mail"]
//   text=Mot de passe oublie            label=Adresse e-mail    placeholder=...
//   or plain CSS: #email, button.row
// Use `frame` for what the extension draws inside the page, for example
//   {"selector": "button.row", "frame": "menu"}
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
