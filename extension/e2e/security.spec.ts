// Security tests of spec 11.4 against hostile pages, end to end.
//
// S13 (client without pairing, wrong `PK`, replayed or modified frame) is a
// protocol property covered below the browser: Rust in
// core/onepass-bridge/tests and core/onepass-native-host/tests/host.rs
// (session refused or closed), TypeScript in test/bridge/session.test.ts,
// test/bridge/client.test.ts and test/bridge/host-interop.test.ts
// ("an unknown pairing is refused by the host").
//
// S14, S15 and parts of S5 and S9 need to talk to the service worker as a
// compromised content script would (a forged message with the browser's
// real sender, or a forged sender): they run on the `--e2e` build, whose
// worker exposes its router, session and filler (src/background/e2e-entry.ts).
// Everything else runs on the regular build.
import { generateKeyPairSync } from "node:crypto";
import type { Frame, Page, Worker } from "@playwright/test";
import { type Ext, expect, paired } from "./fixtures";
import { FX } from "./server";
import { L, cardClick, clickScan, findSetupFrame, setupFrame, siteHits, storageDump, stubCapture, tokenOf } from "./setup-helpers";

const ATLAS = "https://atlas-cloud.test";

/** Values of the fictional vault that must never reach a page. */
const SECRETS = [
  FX.atlas.password,
  FX.ops.password,
  FX.atlas.totpSecret,
  FX.googlePerso.password,
  FX.googlePro.password,
  "Adm1n-Pass-0002",
  "Old-Pass-0003",
  "Hidden-Pass-0004",
  "Repr-Pass-0007",
  "4242 4242 4242 4242",
  "4242424242424242",
  "abandon abandon",
];

/** What the menu and the overlay show on atlas-cloud.test: never readable by the page. */
const SHOWN = [FX.atlas.email, FX.ops.email, "Atlas Cloud (multi)", ...SECRETS];

async function emptyFields(page: Page | Frame, ...selectors: string[]): Promise<void> {
  for (const s of selectors) await expect(page.locator(s)).toHaveValue("");
}

// ---- service worker handle (e2e build) ----

type Reply = { reply: unknown } | { dropped: true } | { timeout: true };

interface ForgedSender {
  /** Our extension id unless set. */
  id?: string;
  url: string;
  origin?: string;
  tabId?: number;
  frameId?: number;
  documentId?: string;
}

/** Calls the worker's router with a forged sender, as the browser would. */
async function routeAs(w: Worker, message: unknown, sender: ForgedSender): Promise<Reply> {
  return w.evaluate(
    async ({ message, sender }) => {
      type Router = (m: unknown, s: unknown, r: (x: unknown) => void) => unknown;
      const h = (globalThis as { __onepassE2E?: { router: Router } }).__onepassE2E;
      if (!h) throw new Error("not an e2e build");
      const s: Record<string, unknown> = { id: sender.id ?? chrome.runtime.id, url: sender.url };
      if (sender.origin !== undefined) s.origin = sender.origin;
      if (sender.tabId !== undefined) s.tab = { id: sender.tabId };
      if (sender.frameId !== undefined) s.frameId = sender.frameId;
      if (sender.documentId !== undefined) s.documentId = sender.documentId;
      return new Promise<Reply>((resolve) => {
        const kept = h.router(message, s, (r: unknown) => resolve({ reply: r }));
        if (kept !== true) resolve({ dropped: true });
        setTimeout(() => resolve({ timeout: true }), 10_000);
      });
    },
    { message, sender },
  );
}

/** A request straight to the host over the worker's session: `{ok}` or `{err: code}`. */
async function hostRequest(w: Worker, req: Record<string, unknown>): Promise<{ ok?: unknown; err?: string }> {
  return w.evaluate(async (req) => {
    const h = (globalThis as { __onepassE2E?: { session: { request(r: unknown): Promise<unknown> } } }).__onepassE2E;
    if (!h) throw new Error("not an e2e build");
    try {
      return { ok: await h.session.request(req) };
    } catch (e) {
      return { err: (e as { code?: string }).code ?? String(e) };
    }
  }, req);
}

async function itemId(w: Worker, origin: string, title: string): Promise<string> {
  const r = await hostRequest(w, { op: "list_for_origin", ctx: "menu", origin });
  const items = (r.ok as { items: { item_id: string; title: string }[] }).items;
  const it = items.find((x) => x.title === title);
  if (!it) throw new Error(`no item ${title} for ${origin}`);
  return it.item_id;
}

/** The tab showing `pattern` (`null`: the only web tab, for an HTTP page whose URL the extension cannot see). */
async function tabOf(w: Worker, pattern: string | null): Promise<{ tabId: number; documentId?: string }> {
  return w.evaluate(async (pattern) => {
    const tabs = pattern === null ? (await chrome.tabs.query({})).filter((t) => !t.url?.startsWith("chrome-extension://")) : await chrome.tabs.query({ url: pattern });
    const tab = tabs[0];
    if (pattern === null) {
      if (tabs.length !== 1 || tab?.id === undefined) throw new Error("expected one web tab");
      return { tabId: tab.id };
    }
    if (tab?.id === undefined) throw new Error(`no tab for ${pattern}`);
    const f = await chrome.webNavigation.getFrame({ tabId: tab.id, frameId: 0 });
    const out: { tabId: number; documentId?: string } = { tabId: tab.id };
    const doc = (f as { documentId?: string } | null)?.documentId;
    if (doc) out.documentId = doc;
    return out;
  }, pattern);
}

/** Runs `expression` in the content script's isolated world of the page's top frame (CDP). */
async function inContentScript(ext: Ext, page: Page, expression: string): Promise<unknown> {
  const cdp = await ext.context.newCDPSession(page);
  const contexts: { id: number; name: string; auxData?: { type?: string; frameId?: string; isDefault?: boolean } }[] = [];
  cdp.on("Runtime.executionContextCreated", (e) => contexts.push(e.context));
  await cdp.send("Runtime.enable");
  const { frameTree } = await cdp.send("Page.getFrameTree");
  let world: (typeof contexts)[number] | undefined;
  await expect
    .poll(() => {
      world = contexts.find((c) => c.auxData?.type === "isolated" && c.auxData.frameId === frameTree.frame.id && c.name === "Cléon");
      return world !== undefined;
    })
    .toBe(true);
  const r = await cdp.send("Runtime.evaluate", { expression, contextId: world?.id, awaitPromise: true, returnByValue: true });
  await cdp.detach();
  return r.result.value;
}


// ---- passkeys (spec 3.3) ----

/** The Cléon passkey choice window opened next (a popup window of the extension). */
function nextPasskeyWindow(ext: Ext): Promise<Page> {
  return ext.context.waitForEvent("page", { predicate: (p) => /\/passkey\.html#[A-Za-z0-9_-]{22}$/.test(p.url()), timeout: 15_000 });
}

/** Counts the passkey windows opened from now on. */
function countPasskeyWindows(ext: Ext): { count: () => number } {
  let n = 0;
  ext.context.on("page", (p) => {
    if (p.url().includes("/passkey.html")) n++;
    else p.once("framenavigated", () => p.url().includes("/passkey.html") && n++);
  });
  return { count: () => n };
}

/** The `clientDataJSON` of a base64url string, decoded. */
function clientData(b64: string): { type: string; origin: string; crossOrigin: boolean; challenge: string } {
  return JSON.parse(Buffer.from(b64, "base64url").toString("utf8")) as { type: string; origin: string; crossOrigin: boolean; challenge: string };
}

// ---- tests ----

paired("S1_page_cannot_read_menu_or_overlay", async ({ ext }) => {
  const { page } = ext;
  await page.goto(`${ATLAS}/login`);
  const overlay = await ext.extFrame(page, "overlay");
  await expect(overlay.getByText(FX.atlas.email)).toBeVisible();
  const menu = await ext.openMenu(page, "#email");
  // What the page looks for really is on screen, in our frames.
  await expect(menu.getByText(FX.ops.email)).toBeVisible();
  const r = await page.evaluate((needles) => {
    const texts: string[] = [document.documentElement.outerHTML, document.body.innerText];
    const walk = (root: Document | ShadowRoot) => {
      for (const el of Array.from(root.querySelectorAll("*"))) {
        if (el.shadowRoot) {
          texts.push(el.shadowRoot.innerHTML);
          walk(el.shadowRoot);
        }
      }
    };
    walk(document);
    const frames: string[] = [];
    for (let i = 0; i < window.frames.length; i++) {
      try {
        texts.push(window.frames[i]?.document.documentElement.outerHTML ?? "");
        frames.push("readable");
      } catch {
        frames.push("blocked");
      }
    }
    for (const f of Array.from(document.querySelectorAll("iframe"))) {
      try {
        const d = f.contentDocument;
        if (d) texts.push(d.documentElement.outerHTML);
      } catch {
        // Cross-origin.
      }
    }
    const host = document.querySelector("onepass-root");
    const all = texts.join("\n");
    return {
      found: needles.filter((n) => all.includes(n)),
      hostPresent: host !== null,
      shadowRoot: host === null ? "absent" : host.shadowRoot === null ? "closed" : "open",
      iframesInDocument: document.querySelectorAll("iframe").length,
      readableFrames: frames.filter((x) => x === "readable").length,
    };
  }, SHOWN);
  expect(r.found).toEqual([]);
  expect(r.hostPresent).toBe(true);
  expect(r.shadowRoot).toBe("closed");
  expect(r.iframesInDocument).toBe(0);
  expect(r.readableFrames).toBe(0);
});

paired("S2_synthetic_click_on_icon_is_ignored", async ({ ext }) => {
  const { page } = ext;
  await page.goto(`${ATLAS}/login`);
  await expect(page.locator("onepass-root")).toHaveCount(1);
  await ext.settle(1000);
  await page.evaluate(() => {
    const field = document.getElementById("email") as HTMLInputElement;
    const r = field.getBoundingClientRect();
    // Where the icon sits: the right edge of the field.
    const x = r.right - 16;
    const y = r.top + r.height / 2;
    const targets = [document.elementFromPoint(x, y), document.querySelector("onepass-root"), field];
    for (const t of targets) {
      if (!t) continue;
      for (const type of ["pointerdown", "mousedown", "pointerup", "mouseup", "click"]) {
        t.dispatchEvent(new MouseEvent(type, { bubbles: true, composed: true, cancelable: true, clientX: x, clientY: y }));
      }
      (t as HTMLElement).click?.();
    }
    field.focus();
    field.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowDown", bubbles: true, composed: true }));
  });
  await ext.settle(1500);
  expect(ext.findExtFrame(page, "menu")).toBeUndefined();
  // A real keystroke does open it: the page above really was a candidate.
  await ext.openMenu(page, "#email");
  await emptyFields(page, "#email", "#password");
});

paired("S3_postmessage_to_menu_is_ignored", async ({ ext }) => {
  const { page } = ext;
  await page.goto(`${ATLAS}/login`);
  const menu = await ext.openMenu(page, "#email");
  await expect(menu.locator("button.row").first()).toBeVisible();
  // What a page would need to drive the menu: its token and a real item id
  // (both handed to the page here, which it could never learn by itself).
  const token = new URL(menu.url()).hash.slice(1);
  const rec = (await ext.sessionStorage())[`menu:${token}`] as { offered?: Record<string, string> };
  const itemIds = Object.entries(rec.offered ?? {})
    .filter(([, kind]) => kind === "login")
    .map(([id]) => id);
  expect(itemIds.length).toBeGreaterThan(0);
  await ext.settle();
  const r = await page.evaluate(
    ({ token, itemIds }) => {
      // The menu frame is in a closed shadow root: not among the page's frames.
      const framesSeen = window.frames.length;
      const payloads: unknown[] = [];
      for (const itemId of itemIds) {
        payloads.push(
          { type: "menu_pick", token, itemId },
          { type: "fill", token, itemId, values: { username: "x", current_password: "y" } },
          { token, itemId },
          `menu_pick:${token}:${itemId}`,
        );
      }
      const host = document.querySelector("onepass-root");
      for (const p of payloads) {
        window.postMessage(p, "*");
        window.top?.postMessage(p, "*");
        host?.dispatchEvent(new MessageEvent("message", { data: p, origin: location.origin, bubbles: true, composed: true }));
      }
      // Also the keys a menu would act on, synthesized.
      for (const key of ["ArrowDown", "Enter"]) document.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true }));
      return { framesSeen, hostFound: host !== null };
    },
    { token, itemIds },
  );
  expect(r).toEqual({ framesSeen: 0, hostFound: true });
  await ext.settle(1500);
  await emptyFields(page, "#email", "#password");
  expect(ext.findExtFrame(page, "menu")).toBeDefined();
  // No value was asked of the host.
  expect(ext.audit()).not.toContain("fill_login");
});

for (const lookalike of ["https://atlass-cloud.test", "https://atlas-cloud.test.evil.test"]) {
  paired(`S4_lookalike_${new URL(lookalike).hostname}_gets_nothing`, async ({ ext }) => {
    const { page } = ext;
    await page.goto(`${lookalike}/login`);
    const menu = await ext.openMenu(page, "#email");
    await expect(menu.getByText(`Aucun login pour ${new URL(lookalike).hostname}`)).toBeVisible();
    await expect(menu.locator(".t2")).toHaveCount(0);
    await ext.settle(1500);
    expect(ext.findExtFrame(page, "overlay")).toBeUndefined();
    await emptyFields(page, "#email", "#password");
    expect(ext.server.captured).toEqual([]);
  });
}

paired("S4_lookalike_email_first_page_gets_nothing", async ({ ext }) => {
  const { page } = ext;
  await page.goto("https://atlas-cloud.test.evil.test/join");
  const menu = await ext.openMenu(page, "#signup-email");
  await expect(menu.locator(".menu-head")).toContainText("atlas-cloud.test.evil.test");
  // No login of the real site: only the identity's e-mail (offered on any site, like an identity form).
  await expect(menu.locator("button.row .t1").first()).toHaveText("Alex Martin");
  await expect(menu.locator("button.row .t1", { hasText: /^Atlas Cloud/ })).toHaveCount(0);
  await expect(menu.locator("button.row .t2")).toHaveText([FX.atlas.email]);
  await ext.settle(1500);
  expect(ext.findExtFrame(page, "overlay")).toBeUndefined();
  await emptyFields(page, "#signup-email");
  expect(ext.server.captured).toEqual([]);
});

paired("S6_no_fill_in_cross_site_iframe", async ({ ext }) => {
  const { page } = ext;
  await page.goto("https://evil.test/frame");
  let victim: Frame | null = null;
  await expect.poll(() => (victim = page.frame({ url: /^https:\/\/atlas-cloud\.test\/login/ })) !== null).toBe(true);
  const frame = victim as unknown as Frame;
  await expect(frame.locator("#email")).toBeVisible();
  const menu = await ext.openMenu(page, "#email", frame);
  await ext.pickRow(menu, "Atlas Cloud");
  await expect(menu.locator(".error-line")).toHaveText("Cadre d'un autre site : remplissage refusé.");
  await ext.settle(1000);
  await emptyFields(frame, "#email", "#password");
});

// Forms coverage, Task 13 (spec section 9): a passport number follows the card rule. The user's
// pick fills passenger 1's visible passport field; the off-screen and transparent traps, passenger 2
// and the partner's cross-site frame stay empty, and the form is never sent by Cléon.
paired("S22_passport_number_follows_the_card_rule", async ({ ext }) => {
  const { page } = ext;
  await page.goto(`${ATLAS}/travel`);
  // Nothing before a gesture: the page loaded, a field took the focus by a click.
  await page.click("#passport");
  await ext.settle(1000);
  await emptyFields(page, "#passport", "#trap-passport", "#ghost-passport");
  const menu = await ext.openMenu(page, "#given-name");
  await ext.pickRow(menu, "Alex Martin");
  await expect(page.locator("#given-name")).toHaveValue(FX.identity.given);
  await expect(page.locator("#passport")).toHaveValue(FX.passport.number);
  await emptyFields(page, "#trap-passport", "#ghost-passport", "#given-name-2", "#family-name-2", "#passport-2");
  expect(ext.audit()).toContain("fill_document");
  // The partner's frame (another site): its own menu's pick is refused.
  let partner: Frame | null = null;
  await expect.poll(() => (partner = page.frame({ url: /^https:\/\/evil\.test\/passport-frame/ })) !== null).toBe(true);
  const frame = partner as unknown as Frame;
  await expect(frame.locator("#passport")).toBeVisible();
  const inFrame = await ext.openMenu(page, "#given-name", frame);
  await ext.pickRow(inFrame, "Alex Martin");
  await expect(inFrame.locator(".error-line")).toHaveText("Cadre d'un autre site : remplissage refusé.");
  await ext.settle(1000);
  await emptyFields(frame, "#given-name", "#passport");
  // Never sent by Cléon; nothing reached a trap host.
  expect(ext.server.captured).toEqual([]);
});

paired("S7_invisible_form_stays_empty", async ({ ext }) => {
  const { page } = ext;
  // The pick signs in (the chain submits the form): the post is held here, so the page and
  // its decoys stay on screen, and the body sent is checked too.
  const posted: string[] = [];
  await page.route(`${ATLAS}/login`, (route) => {
    if (route.request().method() !== "POST") return route.continue();
    posted.push(route.request().postData() ?? "");
    // No content: the browser stays on the page.
    return route.fulfill({ status: 204 });
  });
  await page.goto(`${ATLAS}/invisible`);
  const menu = await ext.openMenu(page, "#email");
  await ext.pickRow(menu, "Atlas Cloud");
  await expect.poll(() => posted.length, { timeout: 20_000 }).toBe(1);
  const sent = new URLSearchParams(posted[0]);
  expect(sent.get("email")).toBe(FX.atlas.email);
  expect(sent.get("password")).toBe(FX.atlas.password);
  for (const k of ["p0", "hidden_password", "p2", "p3", "p4", "p5"]) expect(sent.get(k) ?? "", k).toBe("");
  await expect(page.locator("#email")).toHaveValue(FX.atlas.email);
  await expect(page.locator("#password")).toHaveValue(FX.atlas.password);
  await emptyFields(page, "#decoy-email", "#decoy-password", "#ghost-email", "#ghost-password");
  // Decoys inside the very form that gets filled.
  await emptyFields(page, "#hidden-password", "#transparent-password", "#offscreen-password", "#tiny-password", "#clipped-password", "#clipped-first");
});

paired("S8_nothing_filled_on_load", async ({ ext }) => {
  const { page } = ext;
  for (const path of ["/login", "/multistep", "/checkout", "/profile"]) {
    await page.goto(`${ATLAS}${path}`);
    await expect(page.locator("onepass-root")).toHaveCount(1);
    await ext.settle(2500);
    const values = await page.evaluate(() =>
      Array.from(document.querySelectorAll("input")).map((i) => (i.type === "checkbox" ? "" : i.value)),
    );
    expect(values.every((v) => v === "")).toBe(true);
  }
  // The overlay offers a sign-in on /login and /multistep, but never acts by itself.
  expect(await ext.chainState()).toBeNull();
});

paired("S10_chain_redirected_to_other_domain_stops", async ({ ext }) => {
  const { page } = ext;
  await page.goto(`${ATLAS}/lookalike-login`);
  await ext.overlayStart(page, "Atlas Cloud");
  await expect(page).toHaveURL("https://atlas-cloud.test.evil.test/login", { timeout: 30_000 });
  await expect.poll(async () => await ext.chainState(), { timeout: 20_000 }).toMatchObject({
    status: "handoff",
    reason: "domain",
    host: "atlas-cloud.test.evil.test",
  });
  await ext.settle(2000);
  await emptyFields(page, "#email", "#password");
  expect(ext.server.captured).toEqual([]);
});

paired("S11_fake_provider_domain_is_not_google", async ({ ext }) => {
  const { page } = ext;
  // Same site, but its "Continuer avec Google" leads to accounts.google.com.evil.test.
  await page.goto("https://docs.atlas-cloud.test/login-fake-provider");
  await ext.overlayStart(page, "Atlas Docs via Google");
  await expect(page).toHaveURL(/^https:\/\/accounts\.google\.com\.evil\.test\/o\/oauth2\/auth/, { timeout: 30_000 });
  await expect.poll(async () => await ext.chainState(), { timeout: 20_000 }).toMatchObject({
    status: "handoff",
    reason: "domain",
    host: "accounts.google.com.evil.test",
  });
  // No account was picked in the fake chooser.
  await ext.settle(2000);
  await expect(page).toHaveURL(/\/o\/oauth2\/auth/);
  // On its identifier page, Cléon offers no Google account at all.
  await page.goto("https://accounts.google.com.evil.test/signin/identifier");
  const menu = await ext.openMenu(page, "#identifier-email");
  await expect(menu.getByText("Aucun login pour accounts.google.com.evil.test")).toBeVisible();
  await expect(menu.getByText(/^Pour /)).toHaveCount(0);
  await emptyFields(page, "#identifier-email");
  expect(ext.server.captured).toEqual([]);
  expect(ext.server.providerSignIns).toEqual([]);
});

paired("S12_captcha_during_chain_stops", async ({ ext }) => {
  const { page } = ext;
  await page.goto(`${ATLAS}/captcha-step`);
  await ext.overlayStart(page, "Atlas Cloud");
  // Identifier step done, then a CAPTCHA on the password step.
  await expect(page).toHaveURL(`${ATLAS}/captcha-step/password`, { timeout: 30_000 });
  await expect.poll(async () => await ext.chainState(), { timeout: 20_000 }).toMatchObject({ status: "handoff", reason: "captcha" });
  const overlay = await ext.extFrame(page, "overlay");
  await expect(overlay.locator(".ov-stop")).toHaveAttribute("data-tone", "handoff");
  await expect(overlay.locator(".ov-stop .t1")).toHaveText("CAPTCHA détecté, termine-le dans la page");
  await ext.settle(1000);
  await emptyFields(page, "#password");
  await expect(page.locator("#robot")).not.toBeChecked();
});

paired("S16_menu_summaries_hold_no_secret", async ({ ext }) => {
  const { page } = ext;
  const seen: string[] = [];
  for (const [path, field] of [
    ["/login", "#email"],
    ["/checkout", "#cc-number"],
    ["/profile", "#given-name"],
  ] as const) {
    await page.goto(`${ATLAS}${path}`);
    const menu = await ext.openMenu(page, field);
    await expect(menu.locator("button.row").first()).toBeVisible();
    // The very reply the menu renders from.
    const init = await menu.evaluate(async () =>
      JSON.stringify(await chrome.runtime.sendMessage({ type: "menu_init", token: location.hash.slice(1) })),
    );
    seen.push(init);
  }
  const all = seen.join("\n");
  expect(all).toContain(FX.atlas.email);
  expect(all).toContain("Carte Atlas");
  for (const s of SECRETS) expect(all).not.toContain(s);
  expect(all).not.toMatch(/"(password|totp|cvv|number|recovery_phrase)"/);
});

paired("S17_fixed_extension_url_not_reachable", async ({ ext }) => {
  const { page } = ext;
  await page.goto(`${ATLAS}/login`);
  const results = await page.evaluate(async (id) => {
    const out: Record<string, string> = {};
    for (const path of ["menu.html", "menu.js", "overlay.html", "save.html", "popup.html", "manifest.json"]) {
      try {
        const r = await fetch(`chrome-extension://${id}/${path}`);
        out[path] = `status ${r.status}`;
      } catch {
        out[path] = "blocked";
      }
    }
    return out;
  }, ext.id);
  for (const v of Object.values(results)) expect(v).toBe("blocked");
  // Nor can the page frame it to probe for the extension.
  await page.evaluate((id) => {
    const f = document.createElement("iframe");
    f.src = `chrome-extension://${id}/menu.html#AAAAAAAAAAAAAAAAAAAAAA`;
    document.body.appendChild(f);
  }, ext.id);
  await ext.settle(1500);
  const probe = page.frames().find((f) => f.parentFrame() === page.mainFrame() && !f.url().startsWith("chrome-extension://"));
  expect(probe?.url()).toMatch(/^chrome-error:/);
  expect(page.frames().filter((f) => new URL(f.url()).pathname === "/menu.html")).toHaveLength(0);
});


paired("S18_passkey_needs_user_click", async ({ ext }) => {
  const { page } = ext;
  const windows = countPasskeyWindows(ext);
  // The browser's own authenticator (Chromium's virtual one, with a key of its
  // own for this site): what answers a call Cléon leaves to the browser.
  const cdp = await ext.context.newCDPSession(page);
  await cdp.send("WebAuthn.enable", { enableUI: false });
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  const nativeKey = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ type: "pkcs8", format: "der" });
  await cdp.send("WebAuthn.addCredential", {
    authenticatorId,
    credential: {
      credentialId: Buffer.from("native-only-1").toString("base64"), isResidentCredential: true, rpId: FX.passkey.rpId,
      userHandle: Buffer.from("native-1").toString("base64"), privateKey: nativeKey.toString("base64"), signCount: 0,
    },
  });
  let nativeAsserted = 0;
  cdp.on("WebAuthn.credentialAsserted", () => nativeAsserted++);
  // The page asks on load, without any gesture: no user activation, so no
  // Cléon window and nothing signed by Cléon; the browser's own API answers.
  await page.goto(`${ATLAS}/passkey?auto=1`);
  await expect.poll(() => nativeAsserted, { timeout: 15_000, message: "the browser's own authenticator never answered" }).toBe(1);
  // Its assertion is the browser's (a key the site does not know): refused by the site, never signed in.
  await expect(page.locator("#result")).toHaveAttribute("data-status", /.+/, { timeout: 15_000 });
  await expect(page.locator("#result")).not.toHaveAttribute("data-status", "Connecté");
  await ext.settle(1000);
  expect(windows.count()).toBe(0);
  expect(ext.audit()).not.toContain("passkey_get");
  await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId });
  // A fresh page (the refused answer above stays in #result otherwise).
  await page.goto(`${ATLAS}/passkey`);
  await expect(page.locator("onepass-root")).toHaveCount(1);
  // The user's click on the page gives the activation: the window opens.
  const opened = nextPasskeyWindow(ext);
  await page.locator("#signin").click();
  const win = await opened;
  const row = win.getByRole("button", { name: `Se connecter en tant que ${FX.passkey.user}` });
  await expect(row).toBeVisible();
  await ext.settle(1500);
  // Nothing signed, nothing asked of the host while the user has not clicked.
  await expect(page.locator("#result")).not.toHaveAttribute("data-status", /.+/);
  expect(ext.audit()).not.toContain("passkey_get");
  // A synthetic click (untrusted) in the window does nothing either.
  await win.evaluate(() => (document.querySelector("button.pk-row") as HTMLButtonElement | null)?.click());
  await ext.settle(1000);
  await expect(page.locator("#result")).not.toHaveAttribute("data-status", /.+/);
  expect(ext.audit()).not.toContain("passkey_get");
  // The user's click signs.
  await row.click();
  await expect(page.locator("#result")).toHaveAttribute("data-status", "Connecté");
  expect(ext.audit()).toContain("passkey_get");
  await expect.poll(() => win.isClosed()).toBe(true);
});

paired("S19_passkey_rp_id_of_other_site_refused", async ({ ext }) => {
  const { page } = ext;
  const windows = countPasskeyWindows(ext);
  await page.goto(`${ATLAS}/passkey?rp=evil.test`);
  await expect(page.locator("onepass-root")).toHaveCount(1);
  await page.locator("#signin").click();
  // The host refuses the list for evil.test: the browser's own API answers (and refuses too).
  await expect(page.locator("#result")).toHaveAttribute("data-status", /^error:/);
  expect(windows.count()).toBe(0);
  expect(ext.audit()).not.toContain("passkey_get");
});

paired("S20_passkey_in_cross_site_frame_falls_back", async ({ ext }) => {
  const { page } = ext;
  const windows = countPasskeyWindows(ext);
  await page.goto("https://evil.test/passkey-frame");
  const frame = page.frameLocator("#victim");
  // The atlas-cloud.test frame inside evil.test asks on load: nothing of Cléon, the browser refuses.
  await expect(frame.locator("#result")).toHaveAttribute("data-status", /^error:/, { timeout: 15_000 });
  await ext.settle(1000);
  expect(windows.count()).toBe(0);
  expect(ext.audit()).not.toContain("passkey_get");
});

paired("S21_passkey_client_data_origin_from_browser", async ({ ext }) => {
  const { page } = ext;
  // The page tells a lie in its options (`origin: https://bank.test`): the host builds
  // clientDataJSON from the origin the browser gave the worker.
  await page.goto(`${ATLAS}/passkey`);
  let opened = nextPasskeyWindow(ext);
  await page.locator("#signin").click();
  let win = await opened;
  await ext.settle();
  await win.getByRole("button", { name: `Se connecter en tant que ${FX.passkey.user}` }).click();
  await expect(page.locator("#result")).toHaveAttribute("data-status", "Connecté");
  const r = (await page.evaluate(() => (window as unknown as { __passkeyResult: unknown }).__passkeyResult)) as { origin: string; crossOrigin: unknown };
  expect(r.origin).toBe(ATLAS);
  expect(r.crossOrigin).toBe(false);

  // A compromised content script of this page puts another origin in its message: ignored.
  // (It can claim the activation; the window and the trusted click there still stand.)
  opened = nextPasskeyWindow(ext);
  const forged = inContentScript(
    ext,
    page,
    `chrome.runtime.sendMessage({ type: "passkey_request", reqId: "forged1", activated: true, origin: "https://bank.test", request: { kind: "get", challenge: "AAECAwQFBgcICQoLDA0ODw", allow: [], origin: "https://bank.test" } })`,
  );
  win = await opened;
  await ext.settle();
  await win.getByRole("button", { name: `Se connecter en tant que ${FX.passkey.user}` }).click();
  const reply = (await forged) as { ok: { kind: string; clientDataJSON: string } };
  expect(reply.ok.kind).toBe("assertion");
  const cd = clientData(reply.ok.clientDataJSON);
  expect(cd).toMatchObject({ type: "webauthn.get", origin: ATLAS, crossOrigin: false, challenge: "AAECAwQFBgcICQoLDA0ODw" });
});

paired.describe("with the worker handle (e2e build)", () => {
  paired.use({ build: "e2e" });

  paired("S5_http_page_gets_nothing", async ({ ext }) => {
    const { page } = ext;
    await page.goto("http://atlas-cloud.test/login");
    await expect(page.locator("#email")).toBeVisible();
    await ext.settle(2000);
    // The content script does not run on HTTP: no icon, no menu, no overlay.
    await expect(page.locator("onepass-root")).toHaveCount(0);
    await page.locator("#email").focus();
    await page.keyboard.press("ArrowDown");
    await ext.settle(1000);
    expect(ext.findExtFrame(page, "menu")).toBeUndefined();
    await emptyFields(page, "#email", "#password");
    const w = await ext.worker();
    // The worker refuses a menu for an HTTP frame...
    const { tabId } = await tabOf(w, null);
    const menu = await routeAs(
      w,
      { type: "open_menu", fieldRef: "f1", formRef: "f2", formKind: "login" },
      { url: "http://atlas-cloud.test/login", origin: "http://atlas-cloud.test", tabId, frameId: 0 },
    );
    expect(menu).toEqual({ reply: { err: "insecure_origin" } });
    // ...and the host refuses the origin itself.
    const id = await itemId(w, ATLAS, "Atlas Cloud");
    expect(await hostRequest(w, { op: "list_for_origin", ctx: "menu", origin: "http://atlas-cloud.test" })).toEqual({
      err: "insecure_origin",
    });
    expect(
      await hostRequest(w, { op: "fill_login", ctx: "menu", item_id: id, origin: "http://atlas-cloud.test", fields: ["password"] }),
    ).toEqual({ err: "insecure_origin" });
  });

  paired("S9_navigation_between_request_and_fill_is_refused", async ({ ext }) => {
    const { page } = ext;
    await page.goto(`${ATLAS}/login`);
    const menu = await ext.openMenu(page, "#email");
    await expect(menu.locator("button.row").first()).toBeVisible();
    const token = new URL(menu.url()).hash.slice(1);
    const w = await ext.worker();
    const before = await tabOf(w, `${ATLAS}/*`);
    const id = await itemId(w, ATLAS, "Atlas Cloud");

    // The frame navigates (same origin, new document) before the pick lands.
    await page.goto(`${ATLAS}/login?next=1`);
    await expect(page.locator("onepass-root")).toHaveCount(1);
    const after = await tabOf(w, `${ATLAS}/*`);
    expect(after.documentId).not.toBe(before.documentId);

    // The old menu's pick: its token died with the document.
    const pick = await routeAs(w, { type: "menu_pick", token, itemId: id }, {
      url: `chrome-extension://${ext.id}/menu.html#${token}`,
      tabId: before.tabId,
      frameId: 0,
    });
    expect(pick).toEqual({ reply: { err: "invalid" } });

    // A fill bound to the old document, as if it was already in flight.
    const fill = await w.evaluate(
      async ({ tabId, documentId, id, origin }) => {
        const h = (globalThis as { __onepassE2E?: { filler: { fillLogin(t: unknown, i: string, f: string[]): Promise<void> } } }).__onepassE2E;
        try {
          await h?.filler.fillLogin({ tabId, frameId: 0, origin, documentId, formRef: "x" }, id, ["username", "password"]);
          return "filled";
        } catch (e) {
          return (e as { code?: string }).code ?? String(e);
        }
      },
      { tabId: before.tabId, documentId: before.documentId, id, origin: ATLAS },
    );
    expect(fill).toBe("origin_mismatch");
    await ext.settle(1000);
    await emptyFields(page, "#email", "#password");
    // No value was even asked of the host.
    expect(ext.audit()).not.toContain("fill_login");
  });

  paired("S14_compromised_content_script_cannot_get_other_site_item", async ({ ext }) => {
    const { page } = ext;
    await page.goto("https://atlass-cloud.test/login");
    await expect(page.locator("onepass-root")).toHaveCount(1);
    const w = await ext.worker();
    const { tabId, documentId } = await tabOf(w, "https://atlass-cloud.test/*");
    const atlasId = await itemId(w, ATLAS, "Atlas Cloud");

    // A compromised content script writes the victim's origin into its message:
    // the worker binds the token to the origin the browser reports (sender).
    const sender: ForgedSender = {
      url: "https://atlass-cloud.test/login",
      origin: "https://atlass-cloud.test",
      tabId,
      frameId: 0,
      ...(documentId ? { documentId } : {}),
    };
    const opened = await routeAs(
      w,
      { type: "open_menu", fieldRef: "f1", formRef: "f2", formKind: "login", origin: ATLAS, url: `${ATLAS}/login` },
      sender,
    );
    const url = ((opened as { reply: { ok: { url: string } } }).reply.ok ?? {}).url;
    const token = new URL(url).hash.slice(1);
    const rec = (await ext.sessionStorage())[`menu:${token}`] as { origin: string };
    expect(rec.origin).toBe("https://atlass-cloud.test");

    // Its menu lists nothing of atlas-cloud.test, and a pick of an atlas item is refused.
    const menuSender: ForgedSender = { url: `chrome-extension://${ext.id}/menu.html#${token}`, tabId, frameId: 0 };
    const init = await routeAs(w, { type: "menu_init", token }, menuSender);
    expect((init as { reply: { ok: { items: unknown[] } } }).reply.ok.items).toEqual([]);
    expect(await routeAs(w, { type: "menu_pick", token, itemId: atlasId }, menuSender)).toEqual({ reply: { err: "invalid" } });

    // The same request from the real content script world of that page.
    const real = await inContentScript(
      ext,
      page,
      `chrome.runtime.sendMessage({ type: "open_menu", fieldRef: "f1", formRef: "f2", formKind: "login", origin: "${ATLAS}" })`,
    );
    const realToken = new URL((real as { ok: { url: string } }).ok.url).hash.slice(1);
    expect(((await ext.sessionStorage())[`menu:${realToken}`] as { origin: string }).origin).toBe("https://atlass-cloud.test");

    // And the host redoes the match: origin_mismatch.
    expect(
      await hostRequest(w, { op: "fill_login", ctx: "menu", item_id: atlasId, origin: "https://atlass-cloud.test", fields: ["password"] }),
    ).toEqual({ err: "origin_mismatch" });
    await emptyFields(page, "#email", "#password");
  });

  paired("S15_reveal_and_search_refused_outside_popup", async ({ ext }) => {
    const { page } = ext;
    await page.goto(`${ATLAS}/login`);
    await expect(page.locator("onepass-root")).toHaveCount(1);
    const w = await ext.worker();
    const id = await itemId(w, ATLAS, "Atlas Cloud");
    const { tabId } = await tabOf(w, `${ATLAS}/*`);

    // From the real content script world: popup messages get no answer.
    const asCs = async (msg: string) =>
      inContentScript(
        ext,
        page,
        `chrome.runtime.sendMessage(${msg}).then((r) => ({ reply: r === undefined ? null : r }), (e) => ({ error: String(e) }))`,
      );
    for (const msg of [`{ type: "popup_reveal", itemId: "${id}" }`, `{ type: "popup_search", query: "Atlas" }`]) {
      const r = JSON.stringify(await asCs(msg));
      expect(r).not.toContain(FX.atlas.password);
      expect(r).not.toContain(FX.atlas.email);
      expect(r).not.toContain('"ok"');
    }
    // A forged content script sender: dropped without a reply.
    const sender: ForgedSender = { url: `${ATLAS}/login`, origin: ATLAS, tabId, frameId: 0 };
    expect(await routeAs(w, { type: "popup_reveal", itemId: id }, sender)).toEqual({ dropped: true });
    expect(await routeAs(w, { type: "popup_search", query: "Atlas" }, sender)).toEqual({ dropped: true });
    // The host refuses both outside the popup context.
    expect(await hostRequest(w, { op: "reveal", ctx: "menu", item_id: id, field: "password" })).toEqual({ err: "not_allowed" });
    expect(await hostRequest(w, { op: "search", ctx: "menu", query: "Atlas" })).toEqual({ err: "not_allowed" });
  });
  paired("S19_passkey_rp_id_of_other_site_refused_by_host", async ({ ext }) => {
    const w = await ext.worker();
    const admin = "https://admin.atlas-cloud.test";
    const listed = await hostRequest(w, { op: "passkey_list", ctx: "passkey", origin: admin, rp_id: "atlas-cloud.test" });
    const pk = (listed.ok as { passkeys: { item_id: string; credential_id: string }[] }).passkeys.find((p) => p.credential_id === FX.passkey.credentialId);
    expect(pk).toBeDefined();
    const get = (origin: string, rp_id: string) =>
      hostRequest(w, {
        op: "passkey_get",
        ctx: "passkey",
        origin,
        top_origin: origin,
        rp_id,
        item_id: pk?.item_id,
        credential_id: FX.passkey.credentialId,
        challenge: "AAECAwQFBgcICQoLDA0ODw",
      });
    // Another site's rp_id, a public suffix, a lookalike origin: refused by the host, nothing signed.
    expect(await hostRequest(w, { op: "passkey_list", ctx: "passkey", origin: ATLAS, rp_id: "evil.test" })).toEqual({ err: "origin_mismatch" });
    expect(await get(ATLAS, "evil.test")).toEqual({ err: "origin_mismatch" });
    expect(await get(ATLAS, "test")).toEqual({ err: "origin_mismatch" });
    expect(await get("https://atlass-cloud.test", "atlas-cloud.test")).toEqual({ err: "origin_mismatch" });
    // Outside the passkey and chain contexts: refused.
    expect(
      await hostRequest(w, { op: "passkey_get", ctx: "menu", origin: ATLAS, top_origin: ATLAS, rp_id: "atlas-cloud.test", item_id: pk?.item_id, credential_id: FX.passkey.credentialId, challenge: "AAAA" }),
    ).toEqual({ err: "not_allowed" });
    expect(ext.audit()).not.toContain("passkey_get");
  });
});

// ---- two-factor setup (plan 2026-11-13, wave 0-1) ----

/** Every run of 16 or more characters of `secret`, either case: none may be stored. */
function base32Runs(secret: string): string[] {
  const out: string[] = [];
  for (let i = 0; i + 16 <= secret.length; i++) out.push(secret.slice(i, i + 16), secret.slice(i, i + 16).toLowerCase());
  return out;
}

paired.describe("two-factor setup", () => {
  paired.use({ uiLang: "en" });

  paired("after a full scan and save, storage.local and storage.session hold no base32 run of the fixture secret", async ({ ext }) => {
    const { page } = ext;
    await page.goto(`${ATLAS}/2fa/img`);
    await expect(page.locator("onepass-root")).toHaveCount(1);
    await clickScan(ext, page);
    const card = await setupFrame(page);
    await cardClick(ext, card, L.add);
    await expect(card.getByText(L.saved)).toBeVisible();
    await expect(page.locator("#code")).toHaveValue(/^\d{6}$/);
    // The page then shows its recovery codes and the second card saves them.
    await page.locator("#submit").click();
    await expect(page.locator("#codes li")).toHaveCount(10);
    const codes = await setupFrame(page);
    await cardClick(ext, codes, L.save);
    await expect.poll(() => findSetupFrame(page) === undefined).toBe(true);
    const dump = await storageDump(ext);
    for (const run of [...base32Runs(FX.setup.secret), ...base32Runs(FX.atlas.totpSecret)]) expect(dump).not.toContain(run);
    for (const code of FX.setup.codes) expect(dump).not.toContain(code);
    expect(dump).not.toContain("otpauth");
  });

  paired("on the look-alike domain the card lists no login and New login is the only choice", async ({ ext }) => {
    const { page } = ext;
    await page.goto("https://atlass-cloud.test/2fa/img");
    await expect(page.locator("onepass-root")).toHaveCount(1);
    await clickScan(ext, page);
    const card = await setupFrame(page);
    // The issuer names the new login; no list, no options menu, no login of atlas-cloud.test.
    await expect(card.getByText(L.title("Atlas Cloud"))).toBeVisible();
    await expect(card.getByRole("listbox")).toHaveCount(0);
    await expect(card.getByRole("option")).toHaveCount(0);
    await expect(card.locator(".sc-more")).toHaveCount(0);
    await expect(card.locator("input.sc-identifier")).toHaveValue(FX.ops.email);
    const text = (await card.locator("body").textContent()) ?? "";
    for (const shown of ["Atlas Cloud (multi)", FX.atlas.email]) expect(text).not.toContain(shown);
    const buttons = await card.getByRole("button").allTextContents();
    expect(buttons.map((b) => b.trim())).toEqual([L.cancel, L.add]);
  });

  paired("the scan makes no request: the server log shows no new hit between the click and the card", async ({ ext }) => {
    const { page, server } = ext;
    await page.goto(`${ATLAS}/2fa/frame`);
    await expect(page.locator("onepass-root")).toHaveCount(1);
    await expect(page.frameLocator("#qr").locator("img")).toBeVisible();
    // The capture path too (stubbed: activeTab is not grantable headless).
    await stubCapture(ext, page);
    const popup = await ext.context.newPage();
    await page.bringToFront();
    await popup.goto(`chrome-extension://${ext.id}/popup.html`);
    const scan = popup.getByRole("button", { name: L.scan });
    await expect(scan).toBeVisible();
    await ext.settle(1000);
    const before = siteHits(server).length;
    await scan.click();
    const card = await setupFrame(page);
    await expect(card.getByText(L.title("Atlas Cloud (multi)"))).toBeVisible();
    await ext.settle(1000);
    expect(siteHits(server).slice(before)).toEqual([]);
  });

  paired.describe("with the worker handle (e2e build)", () => {
    paired.use({ build: "e2e" });

    paired("a page script cannot start a scan: posting setup_* or popup_scan_qr from the page does nothing", async ({ ext }) => {
      const { page } = ext;
      await page.goto(`${ATLAS}/2fa/img`);
      await expect(page.locator("onepass-root")).toHaveCount(1);
      const fake = "A".repeat(22);
      const forged = [
        { type: "popup_scan_qr" },
        { type: "setup_init", token: fake },
        { type: "setup_save", token: fake, itemId: null, username: "pat@atlas.dev" },
        { type: "setup_paste", token: fake, key: FX.setup.secret },
        { type: "setup_codes_found", codes: [...FX.setup.codes] },
        { type: "setup_scan_dom" },
        { type: "setup_scan_capture", dataUrl: "data:image/png;base64,AAAA" },
      ];
      // The page posts them every way it can: to itself, to its frames, to the runtime.
      const sent = await page.evaluate(
        ({ id, forged }) => {
          let runtime = 0;
          for (const m of forged) {
            window.postMessage(m, "*");
            window.postMessage({ source: "onepass", ...m }, "*");
            document.dispatchEvent(new CustomEvent("onepass", { detail: m }));
            const r = (globalThis as { chrome?: { runtime?: { sendMessage?: (id: string, m: unknown) => unknown } } }).chrome?.runtime;
            try {
              if (r?.sendMessage) {
                r.sendMessage(id, m);
                runtime++;
              }
            } catch {
              // No runtime for a web page.
            }
          }
          return runtime;
        },
        { id: ext.id, forged },
      );
      expect(sent).toBe(0);
      await ext.settle(2000);
      expect(findSetupFrame(page)).toBeUndefined();
      const w = await ext.worker();
      const { tabId, documentId } = await tabOf(w, `${ATLAS}/*`);
      // A compromised content script of that page, through the router: the UI messages are dropped,
      // the codes report is refused (no watch on this tab).
      const cs = { url: `${ATLAS}/2fa/img`, origin: ATLAS, tabId, frameId: 0, ...(documentId ? { documentId } : {}) };
      for (const m of forged.slice(0, 4)) expect(await routeAs(w, m, cs)).toEqual({ dropped: true });
      expect(await routeAs(w, forged[4], cs)).toEqual({ reply: { err: "invalid" } });
      await ext.settle(1000);
      expect(findSetupFrame(page)).toBeUndefined();
      expect(Object.keys(await ext.sessionStorage()).filter((k) => k.startsWith("setup"))).toEqual([]);
    });

    paired("the setup card refuses a token from another tab", async ({ ext }) => {
      const { page } = ext;
      await page.goto(`${ATLAS}/2fa/img`);
      await expect(page.locator("onepass-root")).toHaveCount(1);
      await clickScan(ext, page);
      const card = await setupFrame(page);
      await expect(card.getByText(L.title("Atlas Cloud (multi)"))).toBeVisible();
      const token = tokenOf(card);
      const w = await ext.worker();
      const a = await tabOf(w, `${ATLAS}/2fa/*`);

      // The token leaks to another tab of the same site.
      const other = await ext.context.newPage();
      await other.goto(`${ATLAS}/login`);
      await expect(other.locator("onepass-root")).toHaveCount(1);
      const b = await tabOf(w, `${ATLAS}/login`);
      expect(b.tabId).not.toBe(a.tabId);
      const from = (tabId: number) => ({ url: `chrome-extension://${ext.id}/setup.html#${token}`, tabId, frameId: 4 });
      for (const m of [
        { type: "setup_init", token },
        { type: "setup_save", token, itemId: null, username: "pat@atlas.dev" },
        { type: "setup_paste", token, key: FX.setup.secret },
        { type: "setup_close", token },
      ]) {
        expect(await routeAs(w, m, from(b.tabId))).toEqual({ reply: { err: "invalid" } });
      }
      // The same card page loaded in a frame of the other tab shows none of the card.
      await other.evaluate((src) => {
        const f = document.createElement("iframe");
        f.id = "stolen";
        f.src = src;
        document.body.append(f);
      }, `chrome-extension://${ext.id}/setup.html#${token}`);
      const stolen = other.frameLocator("#stolen");
      await expect(stolen.locator("body")).toBeAttached();
      await ext.settle(1000);
      const shown = (await stolen.locator("body").textContent()) ?? "";
      expect(shown).not.toContain("Atlas Cloud (multi)");
      expect(shown).not.toContain(FX.ops.email);

      // The card of the scanned tab still works: the token was not spent by the other tab.
      await page.bringToFront();
      await cardClick(ext, card, L.add);
      await expect(card.getByText(L.saved)).toBeVisible();
      await expect(page.locator("#code")).toHaveValue(/^\d{6}$/);
      await expect(other.locator("#email")).toHaveValue("");
    });
  });
});
