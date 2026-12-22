// One Chromium profile with the unpacked extension, every hostname mapped to the local test
// server and every other request aborted. Shared by the Playwright fixtures (fixtures.ts) and
// the UX bench driver (ux-driver-core.ts), so both browse the fictional sites the same way.
import { createHash } from "node:crypto";
import { type BrowserContext, type Worker, chromium } from "@playwright/test";
import type { TestCert } from "./cert";
import type { TestServer } from "./server";

const LOOPBACK = new Set(["127.0.0.1", "::1"]);

/** Hosts a test page may reach; all resolve to 127.0.0.1 (`--host-resolver-rules`). */
export const LOCAL_HOSTS = new Set([
  "atlas-cloud.test",
  "docs.atlas-cloud.test",
  "admin.atlas-cloud.test",
  "atlass-cloud.test",
  "atlas-cloud.test.evil.test",
  "evil.test",
  "sso.evil.test",
  "accounts.google.com",
  "accounts.google.com.evil.test",
]);

/** Chromium's id of an unpacked extension: SHA-256 of its path, 32 hex digits mapped to a-p. */
export function unpackedExtensionId(path: string): string {
  const hex = createHash("sha256").update(path).digest("hex").slice(0, 32);
  return [...hex].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join("");
}

export interface LaunchOptions {
  profile: string;
  /** The unpacked extension (a `dist/chromium*` directory). */
  extPath: string;
  server: TestServer;
  cert: TestCert;
  scheme?: "light" | "dark";
  uiLang?: "fr" | "en";
  headless?: boolean;
  /** Directory for a video of every page, if any. */
  videoDir?: string;
  viewport?: { width: number; height: number };
}

export interface Launched {
  context: BrowserContext;
  /** Extension id (read from the service worker URL, checked against the path). */
  id: string;
  /** The current service worker (a new one after a restart). */
  worker(): Promise<Worker>;
  /** Responses that did not come from the loopback server (must stay empty). */
  remote: string[];
  /** Pending loopback checks: await before reading `remote`. */
  pendingChecks: Promise<void>[];
}

/** Launches the browser. The caller closes `context` (the profile directory is the caller's too). */
export async function launchExtensionContext(o: LaunchOptions): Promise<Launched> {
  const scheme = o.scheme ?? "light";
  const uiLang = o.uiLang ?? "fr";
  const viewport = o.viewport ?? { width: 1280, height: 860 };
  const pendingChecks: Promise<void>[] = [];
  const remote: string[] = [];
  const ctx = await chromium.launchPersistentContext(o.profile, {
    channel: "chromium",
    headless: o.headless ?? true,
    viewport,
    locale: uiLang === "en" ? "en-US" : "fr-FR",
    // Playwright emulates a light scheme by default (in every frame): off for "dark".
    ...(scheme === "dark" ? { colorScheme: null } : {}),
    ...(o.videoDir ? { recordVideo: { dir: o.videoDir, size: viewport } } : {}),
    args: [
      `--disable-extensions-except=${o.extPath}`,
      `--load-extension=${o.extPath}`,
      `--host-resolver-rules=MAP * 127.0.0.1:${o.server.port}, EXCLUDE localhost`,
      `--ignore-certificate-errors-spki-list=${o.cert.spki}`,
      // The extension follows the browser's UI language; the specs read French.
      uiLang === "en" ? "--lang=en-US" : "--lang=fr-FR",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-sync",
      "--disable-background-networking",
      "--disable-component-update",
      ...(scheme === "dark" ? ["--force-dark-mode"] : []),
    ],
  });
  try {
    // Second safety net: nothing but the local test hosts and extension pages.
    await ctx.route("**/*", (route) => {
      const u = new URL(route.request().url());
      const ok =
        u.protocol === "chrome-extension:" ||
        u.protocol === "data:" ||
        ((u.protocol === "https:" || u.protocol === "http:") && LOCAL_HOSTS.has(u.hostname));
      return ok ? route.continue() : route.abort("blockedbyclient");
    });
    // Third net: every network response must come from the loopback server,
    // so a real accounts.google.com (say) can never answer.
    ctx.on("response", (r) => {
      pendingChecks.push(
        r
          .serverAddr()
          .then((a) => {
            if (a && !LOOPBACK.has(a.ipAddress)) remote.push(`${r.url()} from ${a.ipAddress}`);
          })
          .catch(() => undefined),
      );
    });
    const worker = async (): Promise<Worker> => {
      const live = ctx.serviceWorkers().find((w) => w.url().startsWith("chrome-extension://"));
      return live ?? (await ctx.waitForEvent("serviceworker", { timeout: 15_000 }));
    };
    const id = new URL((await worker()).url()).host;
    if (id !== unpackedExtensionId(o.extPath)) {
      console.warn(`e2e: extension id ${id} differs from the path-derived id ${unpackedExtensionId(o.extPath)}`);
    }
    return { context: ctx, id, worker, remote, pendingChecks };
  } catch (e) {
    await ctx.close().catch(() => undefined);
    throw e;
  }
}
