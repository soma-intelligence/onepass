// UX bench extension driver: a persona agent drives the browser extension on the fictional e2e
// sites through a small HTTP command server on 127.0.0.1 (JSON in, JSON out).
//
//   POST /goto {url}            GET  /snapshot             POST /click {selector, frame?}
//   POST /type {selector, text, frame?}   POST /key {combo}   POST /shot {file}
//   POST /popup                 GET  /health
//
// `frame` ("menu" | "overlay" | "save") aims a selector at that extension frame instead of the
// page. Captures go under <runDir>/shots. The PID goes to <runDir>/ext.pid. The browser reaches
// the local test server only (launch.ts aborts every other request and checks every response).
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import * as http from "node:http";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import type { Frame, Page } from "@playwright/test";
import { generateCert } from "./cert";
import { buildHost, HOST_BIN, installHost, prebuildFixtureCache, stageHost } from "./host";
import { CANARY_PATH, startServer } from "./server";
import { launchExtensionContext } from "./launch";

const EXT_ROOT = fileURLToPath(new URL("../", import.meta.url));
const HOST = "127.0.0.1";
const STEP_TIMEOUT_MS = 15_000;
const FRAME_KINDS = ["menu", "overlay", "save"] as const;
type FrameKind = (typeof FRAME_KINDS)[number];

interface Args {
  run: string;
  port: number;
  host: string;
  headless: boolean;
  noBuild: boolean;
}

export function parseArgs(argv: string[]): Args {
  const a: Args = { run: "", port: 47950, host: HOST, headless: false, noBuild: false };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i];
    const v = (): string => {
      const x = argv[++i];
      if (x === undefined) throw new Error(`${k} needs a value`);
      return x;
    };
    if (k === "--run") a.run = resolve(v());
    else if (k === "--port") a.port = Number(v());
    else if (k === "--host") a.host = v();
    else if (k === "--headless") a.headless = true;
    else if (k === "--no-build") a.noBuild = true;
    else throw new Error(`unknown argument ${k}`);
  }
  if (!a.run) throw new Error("usage: ux-driver.ts --run <runDir> [--port 47950] [--headless] [--no-build]");
  if (!Number.isInteger(a.port) || a.port < 1 || a.port > 65535) throw new Error(`bad port ${a.port}`);
  if (a.host !== HOST) throw new Error(`the driver only binds ${HOST} (got ${a.host})`);
  return a;
}

class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

function str(body: Record<string, unknown>, key: string, optional = false): string {
  const v = body[key];
  if (typeof v === "string" && (v !== "" || optional)) return v;
  if (v === undefined && optional) return "";
  throw new HttpError(400, `"${key}" must be a${optional ? "" : " non-empty"} string`);
}

export async function main(argv: string[]): Promise<void> {
  const args = parseArgs(argv);
  const shots = join(args.run, "shots");
  mkdirSync(shots, { recursive: true });
  const log = (m: string) => console.log(`ux-driver: ${m}`);

  if (!args.noBuild) {
    // The development native host's id: the build of the e2e suite.
    execFileSync(process.execPath, ["build.mjs", "chromium", "--dev-host"], { cwd: EXT_ROOT, stdio: "inherit" });
    try {
      buildHost();
    } catch (e) {
      if (!existsSync(HOST_BIN)) throw e;
      log(`cargo build failed, using the existing host binary: ${String(e).split("\n")[0]}`);
    }
  }
  const extPath = join(EXT_ROOT, "dist", "chromium");
  if (!existsSync(join(extPath, "manifest.json"))) throw new Error(`no extension build at ${extPath}`);

  const root = mkdtempSync(join(tmpdir(), "onepass-ux-ext-"));
  const cert = generateCert(join(root, "cert"));
  const staged = stageHost(join(root, "host"));
  const cache = await prebuildFixtureCache(join(root, "prebuild"), staged);
  const server = await startServer(cert);
  const profile = join(root, "profile");
  const launched = await launchExtensionContext({ profile, extPath, server, cert, headless: args.headless });
  const { context, id } = launched;
  installHost(root, join(profile, "NativeMessagingHosts"), id, cache, staged);

  let page: Page = context.pages()[0] ?? (await context.newPage());
  const canary = await page.goto(`https://accounts.google.com${CANARY_PATH}`);
  if (canary?.status() !== 200 || (await canary.text()) !== server.nonce) throw new Error("ux-driver: the local server does not answer for the test hosts");
  context.on("page", (p) => {
    page = p;
  });
  await page.goto("about:blank");

  const frameOf = (kind: FrameKind): Frame => {
    const f = page.frames().find((x) => x.url().startsWith("chrome-extension://") && new URL(x.url()).pathname === `/${kind}.html`);
    if (!f) throw new HttpError(404, `no ${kind} frame on the page`);
    return f;
  };
  const scope = (body: Record<string, unknown>): Page | Frame => {
    const kind = str(body, "frame", true);
    if (!kind) return page;
    if (!(FRAME_KINDS as readonly string[]).includes(kind)) throw new HttpError(400, `"frame" must be one of ${FRAME_KINDS.join(", ")}`);
    return frameOf(kind as FrameKind);
  };
  const shotPath = (file: string): string => {
    const p = isAbsolute(file) ? file : join(shots, file);
    const rel = relative(shots, p);
    if (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel) || !/\.png$/i.test(p)) {
      throw new HttpError(400, "the capture must be a .png under <run>/shots");
    }
    return p;
  };

  async function handle(method: string, path: string, body: Record<string, unknown>): Promise<unknown> {
    // The active page closed (a popup the extension closed, a window.open): fall back to the last one.
    if (page.isClosed()) page = context.pages().at(-1) ?? (await context.newPage());
    switch (`${method} ${path}`) {
      case "GET /health":
        return { ok: true, extensionId: id, url: page.url() };
      case "POST /goto": {
        const url = str(body, "url");
        const resp = await page.goto(url, { timeout: 30_000 });
        return { url: page.url(), status: resp?.status() ?? null };
      }
      case "GET /snapshot": {
        const main = await page.locator("body").ariaSnapshot({ timeout: STEP_TIMEOUT_MS }).catch(() => "");
        const frames: { kind: string; url: string; snapshot: string }[] = [];
        for (const f of page.frames()) {
          if (!f.url().startsWith("chrome-extension://")) continue;
          const snapshot = await f.locator("body").ariaSnapshot({ timeout: 5_000 }).catch(() => "");
          frames.push({ kind: new URL(f.url()).pathname.replace(/^\/|\.html$/g, ""), url: f.url(), snapshot });
        }
        return { url: page.url(), title: await page.title(), snapshot: main, frames };
      }
      case "POST /click":
        await scope(body).click(str(body, "selector"), { timeout: STEP_TIMEOUT_MS });
        return { ok: true };
      case "POST /type": {
        // Trusted keystrokes, as a user types (focus first, then one key per character).
        const s = scope(body);
        const sel = str(body, "selector");
        await s.click(sel, { timeout: STEP_TIMEOUT_MS });
        await page.keyboard.type(str(body, "text"));
        return { ok: true };
      }
      case "POST /key":
        await page.keyboard.press(str(body, "combo"));
        return { ok: true };
      case "POST /shot": {
        const file = shotPath(str(body, "file"));
        mkdirSync(join(file, ".."), { recursive: true });
        await page.screenshot({ path: file });
        return { file };
      }
      case "POST /popup": {
        const p = await context.newPage();
        await p.goto(`chrome-extension://${id}/popup.html`);
        page = p;
        return { url: p.url() };
      }
      default:
        throw new HttpError(404, `no route ${method} ${path}`);
    }
  }

  // One command at a time: a persona clicks, then looks.
  let chain: Promise<unknown> = Promise.resolve();
  const httpServer = http.createServer((req, res) => {
    const reply = (status: number, payload: unknown) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(payload));
    };
    // Only a client that addressed us by our loopback name (no DNS rebinding from a web page).
    if (req.headers.host !== `${HOST}:${args.port}`) return reply(403, { error: "bad Host header" });
    // No web page may drive the browser: a browser always adds Origin to cross-origin requests,
    // and a non-"simple" content type forces a preflight that this server never answers.
    if (req.headers.origin !== undefined) return reply(403, { error: "cross-origin requests are refused" });
    if (req.method === "POST" && !/^application\/json\s*(;|$)/i.test(req.headers["content-type"] ?? "")) {
      return reply(415, { error: "POST needs Content-Type: application/json" });
    }
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > 1_000_000) req.destroy();
      else chunks.push(c);
    });
    req.on("end", () => {
      chain = chain.then(async () => {
        try {
          const raw = Buffer.concat(chunks).toString("utf8");
          const parsed: unknown = raw ? JSON.parse(raw) : {};
          if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new HttpError(400, "the body must be a JSON object");
          const path = new URL(req.url ?? "/", `http://${HOST}`).pathname;
          reply(200, await handle(req.method ?? "GET", path, parsed as Record<string, unknown>));
        } catch (e) {
          if (e instanceof HttpError) reply(e.status, { error: e.message });
          else if (e instanceof SyntaxError) reply(400, { error: "invalid JSON" });
          else reply(500, { error: e instanceof Error ? e.message.split("\n")[0] : String(e) });
        }
      });
    });
  });

  let closing = false;
  const shutdown = async (code: number) => {
    if (closing) return;
    closing = true;
    await new Promise<void>((r) => httpServer.close(() => r())).catch(() => undefined);
    await context.close().catch(() => undefined);
    await Promise.all(launched.pendingChecks);
    await server.close().catch(() => undefined);
    rmSync(join(args.run, "ext.pid"), { force: true });
    rmSync(root, { recursive: true, force: true });
    if (launched.remote.length > 0) {
      console.error(`ux-driver: responses from a non-loopback address: ${launched.remote.join(", ")}`);
      code = code || 1;
    }
    process.exit(code);
  };
  for (const sig of ["SIGINT", "SIGTERM"] as const) process.on(sig, () => void shutdown(0));
  // The browser closing (the user quit the window) ends the driver.
  context.on("close", () => void shutdown(0));

  await new Promise<void>((ok, fail) => {
    httpServer.once("error", fail);
    httpServer.listen(args.port, HOST, ok);
  });
  writeFileSync(join(args.run, "ext.pid"), `${process.pid}\n`);
  console.log(JSON.stringify({ ready: true, host: HOST, port: args.port, pid: process.pid, extensionId: id }));
}
