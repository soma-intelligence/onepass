// Visual check on the real extension and host (not part of the suite): the
// popup, the in-field icon and the inline menu anchored to its field, the
// save prompt, and every state of signing in with a provider (menu, account
// picker, offer, progress, success, stops, link prompt), in dark and light.
// Runs only with ONEPASS_E2E_SHOTS=<dir>:
//
//   ONEPASS_E2E_SHOTS=/tmp npx playwright test -c e2e/playwright.config.ts shots
//
// Real provider pages are never reached: accounts.google.com is the local,
// fictional chooser of server.ts. A provider page answers "204 No Content"
// once (page.route), so a running chain waits mid-step for its picture.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { chromium, test as plain, type Page } from "@playwright/test";
import QRCode from "qrcode";
import { type Ext, expect, paired } from "./fixtures";
import { FX } from "./server";

const OUT = process.env.ONEPASS_E2E_SHOTS;
const ATLAS = "https://atlas-cloud.test";
const DOCS = "https://docs.atlas-cloud.test";

paired.skip(!OUT, "set ONEPASS_E2E_SHOTS to a directory");

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function shot(page: Page, name: string, scheme: string): Promise<void> {
  await page.screenshot({ path: join(OUT ?? "", `onepass-social-${name}-${scheme}.png`) });
}

/** The card offers itself once per site and tab: the next picture of an offer needs a tab of its own. */
async function freshTab(ext: Ext, old: Page, scheme: "dark" | "light"): Promise<Page> {
  const page = await ext.context.newPage();
  await page.emulateMedia({ colorScheme: scheme });
  await page.setViewportSize({ width: 900, height: 620 });
  await old.close();
  return page;
}

async function chainEnded(ext: Ext, reason?: string): Promise<void> {
  await expect
    .poll(async () => await ext.chainState(), { timeout: 30_000 })
    .toMatchObject(reason ? { status: "handoff", reason } : { status: "done" });
}

async function overlayText(ext: Ext, page: Page, text: string | RegExp): Promise<void> {
  // Polled on whichever overlay frame the page has now (the progress moves
  // to a new frame on each page of the chain).
  await expect
    .poll(
      async () => {
        const f = ext.findExtFrame(page, "overlay");
        // The live line: the phase while it runs (read to screen readers), the outcome after.
        return f ? await f.locator('[role="status"]').first().textContent({ timeout: 500 }).catch(() => null) : null;
      },
      { timeout: 20_000 },
    )
    .toMatch(typeof text === "string" ? new RegExp(`^${text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`) : text);
  // Shown once its height is known, then the reveal transition.
  await ext.settle(600);
}

for (const scheme of ["dark", "light"] as const) {
  paired(`shots_${scheme}`, async ({ ext }) => {
    const out = OUT ?? "";
    const { page } = ext;
    await page.emulateMedia({ colorScheme: scheme });

    // Inline menu under the email field of the login page.
    await page.setViewportSize({ width: 900, height: 620 });
    await page.goto(`${ATLAS}/login`);
    const menu = await ext.openMenu(page, "#email");
    await expect(menu.locator(".menu-head")).toContainText("atlas-cloud.test");
    await ext.settle();
    await page.screenshot({ path: join(out, `onepass-ext-inline-menu-${scheme}.png`) });

    // Remplir on a sign-in form signs in (as menu_fill_login): filled, then sent by OnePass.
    await ext.pickRow(menu, "Atlas Cloud");
    await expect(page.locator("#status")).toHaveText("Connecté", { timeout: 30_000 });
    await page.screenshot({ path: join(out, `onepass-ext-filled-${scheme}.png`) });

    // The popup page on the same tab context.
    const popup = await ext.context.newPage();
    await popup.emulateMedia({ colorScheme: scheme });
    await popup.setViewportSize({ width: 780, height: 600 });
    await popup.goto(`chrome-extension://${ext.id}/popup.html`);
    await expect(popup.getByPlaceholder("Rechercher dans Cléon")).toBeVisible();
    // Opened as a tab, the popup has no site of its own: search instead.
    await popup.getByPlaceholder("Rechercher dans Cléon").fill("Atlas");
    const first = popup.locator(".pp-list button.row").first();
    await first.click();
    await expect(popup.locator(".pp-detail")).toBeVisible();
    await popup.waitForTimeout(400);
    await popup.screenshot({ path: join(out, `onepass-ext-popup-${scheme}.png`) });
    await popup.close();
  });

  paired(`shots_social_menu_${scheme}`, async ({ ext }) => {
    let { page } = ext;
    await page.emulateMedia({ colorScheme: scheme });
    await page.setViewportSize({ width: 900, height: 620 });

    // The offer, alone, on a page that signs in with Google.
    await page.goto(`${DOCS}/login`);
    const offer = await ext.extFrame(page, "overlay");
    await expect(offer.locator('.ov-pill[data-provider="google"]')).toHaveCount(1);
    await ext.settle();
    await shot(page, "offer", scheme);

    // The menu takes its place: one surface.
    const menu = await ext.openMenu(page, "#email");
    await expect(menu.locator('button.row[data-provider="google"]').first()).toBeVisible();
    await expect.poll(() => ext.findExtFrame(page, "overlay")).toBeUndefined();
    await ext.settle();
    await shot(page, "menu-providers", scheme);

    // Keyboard: the arrows move the highlight, the focus stays in the field.
    await page.keyboard.press("ArrowDown");
    await expect(menu.locator("button.row.active")).toHaveCount(1);
    await ext.settle(300);
    await shot(page, "menu-keyboard", scheme);

    // The other Google account, unfolded inline.
    await menu.locator("button.row-fold").click();
    await expect(menu.locator("button.row-sub")).toHaveCount(1);
    await ext.settle();
    await shot(page, "menu-picker", scheme);

    // Continue with Google: the progress where the user clicked. The
    // provider's page answers 204 (no navigation), so the chain waits there
    // and the picture shows it mid-step.
    await page.route(/accounts\.google\.com\/o\/oauth2\/auth/, (route) => route.fulfill({ status: 204 }), { times: 1 });
    await ext.settle();
    await menu.locator('button.row[data-provider="google"]:not(.row-sub)').click();
    await overlayText(ext, page, "Ouverture de Google…");
    await shot(page, "progress-opening", scheme);
    const overlay = ext.findExtFrame(page, "overlay");
    await overlay?.getByRole("button", { name: "Annuler" }).click();
    await expect.poll(async () => (await ext.chainState())?.status).toBe("stopped");

    // On the provider's chooser, picking the account (the next page waits too).
    page = await freshTab(ext, page, scheme);
    await page.goto(`${DOCS}/login`);
    await page.route(/accounts\.google\.com\/signin\/identifier/, (route) => route.fulfill({ status: 204 }), { times: 1 });
    await ext.overlayStart(page, "Atlas Docs via Google");
    await expect(page).toHaveURL(/accounts\.google\.com\/o\/oauth2\/auth/, { timeout: 20_000 });
    await overlayText(ext, page, `Choix de ${FX.googlePerso.email}…`);
    await shot(page, "progress-choosing", scheme);
    await ext.findExtFrame(page, "overlay")?.getByRole("button", { name: "Annuler" }).click();
    await expect.poll(async () => (await ext.chainState())?.status).toBe("stopped");

    // The whole chain, back on the site, signed in.
    page = await freshTab(ext, page, scheme);
    await page.goto(`${DOCS}/login`);
    await ext.overlayStart(page, "Atlas Docs via Google");
    await expect(page).toHaveURL(/^https:\/\/atlas-cloud\.test\/oauth\/callback/, { timeout: 30_000 });
    await chainEnded(ext);
    await overlayText(ext, page, "Connecté");
    await shot(page, "success", scheme);
  });

  paired(`shots_social_stops_${scheme}`, async ({ ext }) => {
    let { page } = ext;
    await page.emulateMedia({ colorScheme: scheme });
    await page.setViewportSize({ width: 900, height: 620 });

    await page.goto(`${ATLAS}/captcha`);
    await ext.overlayStart(page, "Atlas Cloud");
    await chainEnded(ext, "captcha");
    await overlayText(ext, page, "CAPTCHA détecté, termine-le dans la page");
    await shot(page, "stop-captcha", scheme);
    page = await freshTab(ext, page, scheme);

    await page.goto(`${ATLAS}/sso-login`);
    await ext.overlayStart(page, "Atlas Cloud");
    await chainEnded(ext, "domain");
    await overlayText(ext, page, "Le domaine a changé : sso.evil.test");
    await shot(page, "stop-domain", scheme);
    page = await freshTab(ext, page, scheme);

    await page.goto(`${ATLAS}/multistep`);
    await ext.overlayStart(page, "Atlas Cloud (multi)");
    await chainEnded(ext, "otp");
    await overlayText(ext, page, "Code reçu par SMS ou email : saisis-le");
    await shot(page, "stop-otp", scheme);
    page = await freshTab(ext, page, scheme);

    // The provider's chooser does not list the account the site uses.
    await page.route(/accounts\.google\.com\/o\/oauth2\/auth/, (route) =>
      route.fulfill({
        status: 200,
        contentType: "text/html; charset=utf-8",
        body:
          '<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>Choisir un compte</title><link rel="stylesheet" href="/style.css"></head>' +
          '<body><main><h1>Choisir un compte</h1><p>pour continuer vers atlas-docs</p><ul class="accounts">' +
          `<li><a class="button" id="acc-pro" href="/signin/identifier" data-email="${FX.googlePro.email}">Alex Martin<br>${FX.googlePro.email}</a></li>` +
          '<li><a class="button" id="acc-other" href="/signin/identifier">Utiliser un autre compte</a></li></ul></main></body></html>',
      }),
    );
    await page.goto(`${DOCS}/login`);
    await ext.overlayStart(page, "Atlas Docs via Google");
    await chainEnded(ext, "account");
    await overlayText(ext, page, `${FX.googlePerso.email} n'est pas proposé par Google`);
    await shot(page, "stop-account", scheme);
  });

  paired(`shots_social_save_${scheme}`, async ({ ext }) => {
    const { page } = ext;
    await page.emulateMedia({ colorScheme: scheme });
    await page.setViewportSize({ width: 900, height: 620 });

    // Signed in with Google by hand on a site with no link yet.
    await page.goto(`${ATLAS}/login-google`);
    await expect(page.locator("onepass-root")).toHaveCount(1);
    await page.locator("#provider").click();
    await expect(page).toHaveURL(/accounts\.google\.com\/o\/oauth2\/auth/);
    await page.locator("#acc-perso").click();
    await page.locator("#identifier-email").fill(FX.googlePerso.email);
    await page.locator("#next").click();
    await page.locator("#password").fill(FX.googlePerso.password);
    await page.locator("#next").click();
    await expect(page).toHaveURL(/^https:\/\/atlas-cloud\.test\/oauth\/callback/);
    const save = await ext.extFrame(page, "save");
    await expect(save.getByText("atlas-cloud.test avec Google")).toBeVisible();
    await ext.settle();
    await shot(page, "save-link", scheme);
  });
}

// ---- the two-factor setup card (setup.html) ----
//
// Every state of the card, as the user sees it in the top right corner of a site's security page:
// the built `setup.html` in a 340 px frame, its worker answered by a stub (no host, no vault, no
// seed: fictional issuer, accounts and code). The frame takes the height the card reports
// (`setup_resize`), like the content script does. File names: `setup-<state>-<scheme>[-en].png`.

const SETUP_DIST = join(import.meta.dirname, "..", "dist", "chromium");
const SETUP_TOKEN = "AbCdEfGhIjKlMnOpQrStUv";
const SETUP_STATES = ["confirm", "mismatch", "replace", "list", "newlogin", "paste", "code", "codes"] as const;

/** The stub worker, run in the card's frame before its script (state from `?s=`). */
function setupStub(lang: string): void {
  if (!location.pathname.startsWith("/__setup/")) return;
  const s = new URLSearchParams(location.search).get("s") ?? "confirm";
  const alex = { itemId: "it_01", title: "Atlas Cloud", username: "alex@atlas.dev", hasTotp: s === "replace", associated: false };
  const sam = { itemId: "it_02", title: "Atlas (work)", username: "sam@atlas.dev", hasTotp: false, associated: false };
  const docs = { itemId: "it_03", title: "Atlas Docs", username: "alex@atlas.dev", hasTotp: false, associated: true };
  const base = { mode: "confirm", issuer: "Atlas Cloud", account: "alex@atlas.dev", candidates: [alex], selected: "it_01", mismatch: false };
  const init =
    s === "mismatch"
      ? { ...base, account: "pat@atlas.dev", mismatch: true }
      : s === "list" || s === "newlogin"
        ? { ...base, candidates: [alex, sam, docs] }
        : s === "paste"
          ? { ...base, mode: "paste", issuer: "atlas-cloud.test", account: "" }
          : s === "codes"
            ? { ...base, mode: "codes", issuer: "atlas-cloud.test", account: "", codeCount: 10 }
            : base;
  const reply = (m: { type: string; height?: number }): unknown => {
    switch (m.type) {
      case "setup_init":
        return { ok: init };
      case "setup_resize":
        parent.postMessage({ setupHeight: m.height }, "*");
        return { ok: {} };
      case "setup_save":
        return { ok: s === "replace" ? { status: "exists" } : s === "code" ? { status: "saved", code: "482913", remaining: 21 } : { status: "saved" } };
      default:
        return { ok: {} };
    }
  };
  (globalThis as unknown as { chrome: unknown }).chrome = {
    runtime: { id: "setup-shots", sendMessage: async (m: { type: string }) => reply(m) },
    i18n: { getUILanguage: () => lang },
  };
}

/** A fictional security page with a setup QR (test secret), the card's frame in the corner. */
async function setupPage(): Promise<string> {
  const qr = await QRCode.toDataURL("otpauth://totp/Atlas%20Cloud:alex%40atlas.dev?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Atlas%20Cloud", { margin: 1, width: 180 });
  return `<!doctype html><html><head><meta charset="utf-8"><style>
    :root { color-scheme: light dark; }
    body { margin: 0; font: 15px/1.5 -apple-system, system-ui, sans-serif; background: Canvas; color: CanvasText; }
    main { max-width: 520px; margin: 64px 0 0 72px; }
    h1 { font-size: 24px; margin: 0 0 8px; } p { opacity: .7; margin: 0 0 24px; }
    img { display: block; border-radius: 8px; background: #fff; }
    label { display: block; margin: 24px 0 6px; } input { font: inherit; padding: 8px 10px; width: 160px; }
    iframe { position: fixed; top: 16px; right: 16px; width: 340px; height: 120px; border: 0; border-radius: 20px; color-scheme: normal;
      box-shadow: 0 0 0 .5px rgba(0,0,0,.16), 0 6px 20px rgba(0,0,0,.16); }
  </style></head><body><main>
    <h1>Two-factor authentication</h1><p>Scan this code with your authenticator app, then enter the 6-digit code.</p>
    <img src="${qr}" width="180" height="180" alt="">
    <label for="otp">Code</label><input id="otp" autocomplete="one-time-code">
  </main><iframe id="card"></iframe>
  <script>addEventListener("message", (e) => { if (e.data && e.data.setupHeight) document.getElementById("card").style.height = e.data.setupHeight + "px"; });</script>
  </body></html>`;
}

for (const lang of ["fr", "en"] as const) {
  for (const scheme of ["light", "dark"] as const) {
    plain(`setup_card_shots_${lang}_${scheme}`, async () => {
      plain.skip(!OUT, "set ONEPASS_E2E_SHOTS to a directory");
      const browser = await chromium.launch({ channel: "chromium", headless: true });
      try {
        const page = await browser.newPage({ viewport: { width: 1000, height: 600 }, colorScheme: scheme, deviceScaleFactor: 2 });
        // Nothing leaves the machine: every request is answered here.
        const html = await setupPage();
        await page.route("**/*", async (route) => {
          const u = new URL(route.request().url());
          if (u.hostname !== "atlas-cloud.test") return route.abort("blockedbyclient");
          if (u.pathname === "/security") return route.fulfill({ contentType: "text/html", body: html });
          const file = u.pathname.replace(/^\/__setup\//, "");
          if (!["setup.html", "setup.js", "theme.css"].includes(file)) return route.fulfill({ status: 404, body: "" });
          const type = file.endsWith(".js") ? "text/javascript" : file.endsWith(".css") ? "text/css" : "text/html";
          return route.fulfill({ contentType: type, body: readFileSync(join(SETUP_DIST, file)) });
        });
        await page.addInitScript(setupStub, lang);
        for (const state of SETUP_STATES) {
          await page.goto(`${ATLAS}/security`);
          const src = `${ATLAS}/__setup/setup.html?s=${state}#${SETUP_TOKEN}`;
          await page.locator("#card").evaluate((f, url) => ((f as HTMLIFrameElement).src = url), src);
          const card = page.frameLocator("#card");
          await expect(card.locator(".save-card, .saved")).toBeVisible();
          // Past the click guard of a freshly shown card.
          await wait(400);
          if (state === "replace" || state === "code") {
            await card.locator("button.sc-primary").click();
            await expect(card.locator(state === "code" ? ".sc-code" : ".sc-note")).toBeVisible();
          } else if (state === "newlogin") {
            await card.locator("button.sc-pick").last().click();
            await expect(card.locator("input.sc-identifier")).toBeVisible();
          } else if (state === "paste") {
            await card.locator("input.sc-key").fill("JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP");
          }
          await wait(250);
          await page.screenshot({ path: join(OUT ?? "", `setup-${state}-${scheme}${lang === "fr" ? "" : "-en"}.png`) });
        }
      } finally {
        await browser.close();
      }
    });
  }
}
