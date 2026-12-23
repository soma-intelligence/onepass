// Smoke of the UX bench extension driver (not part of `npm run e2e`):
//
//   node --experimental-strip-types extension/e2e/ux-driver.smoke.ts [--headless]
//
// Starts the driver, opens the login page of the fictional Atlas Cloud, checks the snapshot
// holds the login form, writes a PNG, opens the popup, then stops the driver.
import { type ChildProcess, spawn } from "node:child_process";
import * as http from "node:http";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const PORT = 47950;
const here = fileURLToPath(new URL("./", import.meta.url));
const run = mkdtempSync(join(tmpdir(), "ux-driver-smoke-"));
const headless = process.argv.includes("--headless");
let child: ChildProcess | undefined;
let failed: unknown;

function assert(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error(`smoke: ${msg}`);
}

async function call(method: "GET" | "POST", path: string, body?: unknown): Promise<any> {
  const r = await fetch(`http://127.0.0.1:${PORT}${path}`, {
    method,
    ...(body === undefined ? {} : { body: JSON.stringify(body), headers: { "content-type": "application/json" } }),
  });
  const json = (await r.json()) as any;
  assert(r.ok, `${method} ${path} -> ${r.status} ${JSON.stringify(json)}`);
  return json;
}

try {
  child = spawn(process.execPath, ["--experimental-strip-types", join(here, "ux-driver.ts"), "--run", run, "--port", String(PORT), ...(headless ? ["--headless"] : [])], {
    stdio: ["ignore", "pipe", "inherit"],
    env: { ...process.env, RUSTC_WRAPPER: process.env.RUSTC_WRAPPER ?? "" },
  });
  const exited = new Promise<number | null>((r) => child?.once("exit", r));
  await new Promise<void>((ok, fail) => {
    let out = "";
    const timer = setTimeout(() => fail(new Error("smoke: the driver did not start in 300 s")), 300_000);
    child?.stdout?.on("data", (c: Buffer) => {
      process.stdout.write(c);
      out += c.toString();
      if (out.includes('"ready":true')) {
        clearTimeout(timer);
        ok();
      }
    });
    void exited.then((code) => fail(new Error(`smoke: the driver exited early (${code})`)));
  });

  assert(Number(readFileSync(join(run, "ext.pid"), "utf8")) === child.pid, "ext.pid holds the driver pid");
  await call("POST", "/goto", { url: "https://atlas-cloud.test/login" });
  const snap = await call("GET", "/snapshot");
  assert(/Connexion/.test(snap.snapshot), `snapshot has the login heading: ${snap.snapshot}`);
  assert(/textbox "Adresse e-mail"/.test(snap.snapshot) && /textbox "Mot de passe"/.test(snap.snapshot), `snapshot has the form fields: ${snap.snapshot}`);
  assert(/button "Se connecter"/.test(snap.snapshot), "snapshot has the submit button");
  await call("POST", "/click", { selector: "#email" });
  await call("POST", "/type", { selector: "#email", text: "alex@atlas.dev" });
  await call("POST", "/key", { combo: "Tab" });
  const shot = await call("POST", "/shot", { file: "login.png" });
  const png = readFileSync(shot.file);
  assert(png.subarray(1, 4).toString() === "PNG" && png.length > 1000, "the capture is a PNG");
  assert(shot.file.startsWith(join(run, "shots")), "the capture is under the run dir");
  const popup = await call("POST", "/popup", {});
  assert(/^chrome-extension:\/\/[a-p]{32}\/popup\.html$/.test(popup.url), `popup url ${popup.url}`);
  assert((await call("GET", "/snapshot")).url === popup.url, "the popup is the active page");
  // Guards: capture outside <run>/shots, foreign Host, Origin header, non-JSON POST.
  const post = (body: string, headers: Record<string, string>) =>
    fetch(`http://127.0.0.1:${PORT}/shot`, { method: "POST", body, headers });
  const json = { "content-type": "application/json" };
  assert((await post('{"file":"/tmp/x.png"}', json)).status === 400, "capture outside the run dir refused");
  assert((await post('{"file":"x.txt"}', json)).status === 400, "capture that is not a .png refused");
  assert((await post('{"file":"x.png"}', { ...json, origin: "https://evil.test" })).status === 403, "Origin header refused");
  assert((await post('{"file":"x.png"}', { "content-type": "text/plain" })).status === 415, "text/plain POST refused");
  assert((await post('{"file":"x.png"}', {})).status === 415, "POST without content type refused");
  const hostStatus = await new Promise<number>((ok, fail) => {
    const r = http.request({ host: "127.0.0.1", port: PORT, path: "/health", headers: { host: "evil.test" } }, (res) => {
      res.resume();
      ok(res.statusCode ?? 0);
    });
    r.once("error", fail);
    r.end();
  });
  assert(hostStatus === 403, "foreign Host header refused");
  assert((await call("GET", "/health")).ok === true, "a plain GET still works");

  child.kill("SIGTERM");
  await Promise.race([exited, new Promise((r) => setTimeout(r, 30_000))]);
  assert(!existsSync(join(run, "ext.pid")), "ext.pid removed on stop");
  console.log("smoke: ok");
} catch (e) {
  failed = e;
} finally {
  child?.kill("SIGKILL");
  rmSync(run, { recursive: true, force: true });
}
if (failed) {
  console.error(failed);
  process.exit(1);
}
