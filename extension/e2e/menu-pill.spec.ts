// The founder's report of 2026-11-03 (accounts.google.com, macOS in dark
// mode), one test per bug, on the local pages with fictional data:
// - "Remplir" filled one page only (the identifier, or just the password):
//   on a sign-in form it now runs the sign-in to its end, code included;
// - the pill's other accounts were unreachable (their chevron sat, hidden,
//   under the close button in the pill's corner): now "Other logins" hangs
//   under the capsule and opens a searchable list;
// - a page that declares a light scheme turned the menu light on a dark Mac,
//   and painted an opaque white backdrop under the dark pill (the white line).
import type { Page } from "@playwright/test";
import { type Ext, expect, paired } from "./fixtures";
import { readPng } from "./png";
import { FX } from "./server";

const ATLAS = "https://atlas-cloud.test";

paired("menu_fill_runs_a_multistep_signin_to_the_end", async ({ ext }) => {
  const { page } = ext;
  await page.goto(`${ATLAS}/multistep`);
  const menu = await ext.openMenu(page, "#email");
  await ext.pickRow(menu, "Atlas Cloud");
  // Identifier, then password, then the TOTP code: one pick.
  await expect(page.locator("#status")).toHaveText("Connecté", { timeout: 30_000 });
  await expect(page.locator("#detail")).toHaveText(FX.atlas.email);
});

paired("menu_fill_on_the_password_step_finishes_with_the_code", async ({ ext }) => {
  const { page } = ext;
  await page.goto(`${ATLAS}/multistep`);
  await page.locator("#email").fill(FX.atlas.email);
  await page.locator("#next").click();
  await expect(page).toHaveURL(`${ATLAS}/multistep/password`);
  const menu = await ext.openMenu(page, "#password");
  await ext.pickRow(menu, "Atlas Cloud");
  await expect(page.locator("#status")).toHaveText("Connecté", { timeout: 30_000 });
});

paired("menu_fill_on_google_identifier_goes_through_the_password_page", async ({ ext }) => {
  const { page } = ext;
  await page.goto("https://accounts.google.com/signin/identifier");
  const menu = await ext.openMenu(page, "#identifier-email");
  await ext.pickRow(menu, "Google perso");
  // The identifier page, then the password page: Google accepted the account.
  await expect.poll(() => ext.server.providerSignIns, { timeout: 30_000 }).toEqual([FX.googlePerso.email]);
});

paired("pill_other_logins_are_reachable", async ({ ext }) => {
  const { page } = ext;
  await page.goto(`${ATLAS}/login`);
  const overlay = await ext.extFrame(page, "overlay");
  const others = overlay.locator(".ov-others");
  await expect(others).toHaveCount(1);
  await ext.settle();
  // One capsule: the login, a text "Sign in" and x inside; "Other logins" hangs under it, once.
  const look = await overlay.locator(".ov-pill").evaluate((pill) => {
    const tab = pill.parentElement?.querySelector(".ov-others");
    const a = pill.getBoundingClientRect();
    const b = tab?.getBoundingClientRect();
    return {
      closeInside: !!pill.querySelector(".ov-close"),
      signIn: !!pill.querySelector(".ov-signin"),
      tabUnder: b ? b.top >= a.bottom - 2 && b.left > a.left && b.right < a.right : false,
      opacity: tab ? getComputedStyle(tab).opacity : null,
    };
  });
  expect(look).toEqual({ closeInside: true, signIn: true, tabUnder: true, opacity: "1" });
  // The site has exactly one other login: the tab under the capsule is that login itself, named,
  // and one click signs in with it (9b7731354); a searchable list only with more.
  await expect(others).toHaveClass(/\bov-other\b/);
  // The app decides which of the two comes first, in the capsule; the tab holds the other one.
  const logins = [
    { email: FX.atlas.email, title: "Atlas Cloud" },
    { email: FX.ops.email, title: "Atlas Cloud (multi)" },
  ];
  const shown = await overlay.locator(".ov-pill .t1").textContent();
  expect(logins.map((l) => l.email)).toContain(shown);
  const other = logins.find((l) => l.email !== shown)!;
  // The row names the account; the login's title is its tooltip.
  await expect(others.locator(".t1")).toHaveText(other.email);
  await expect(others.locator(".t1")).toHaveAttribute("title", other.title);
  await expect(others).toHaveAttribute("aria-label", `Se connecter avec ${other.email}`);
  await others.click();
  await expect(page.locator("#status")).toHaveText("Connecté", { timeout: 30_000 });
  await expect(page.locator("#detail")).toHaveText(other.email);
});

/** Atlas pages, dark, that declare only a light scheme (as some sign-in pages do). */
async function lightDeclaredDarkPage(page: Page) {
  await page.addInitScript(() => {
    if (location.hostname !== "atlas-cloud.test") return;
    const add = () => {
      if (!document.head) return false;
      const meta = document.createElement("meta");
      meta.name = "color-scheme";
      meta.content = "light";
      const style = document.createElement("style");
      style.textContent = "html, body { background: #202124 !important; color: #e8eaed; }";
      document.head.prepend(meta, style);
      return true;
    };
    if (!add()) new MutationObserver((_, o) => add() && o.disconnect()).observe(document, { childList: true, subtree: true });
  });
}

paired.describe("dark system", () => {
  paired.use({ scheme: "dark" });

  paired("menu_follows_a_dark_system_on_a_page_declaring_light", async ({ ext }) => {
    const { page } = ext;
    await lightDeclaredDarkPage(page);
    await page.goto(`${ATLAS}/checkout`);
    expect(await page.evaluate(() => matchMedia("(prefers-color-scheme: dark)").matches), "system in dark mode").toBe(true);
    const menu = await ext.openMenu(page, "#cc-number");
    await menu.locator(".menu").waitFor();
    expect(await menu.evaluate(() => matchMedia("(prefers-color-scheme: dark)").matches)).toBe(true);
    const bg = await menu.evaluate(() => getComputedStyle(document.body).backgroundColor);
    // The inset list's grouped background, dark.
    expect(bg).toBe("rgb(28, 28, 30)");
  });

  paired("pill_has_no_light_backdrop_on_a_page_declaring_light", async ({ ext }) => {
    const { page } = ext;
    await lightDeclaredDarkPage(page);
    await page.goto(`${ATLAS}/login`);
    const overlay = await ext.extFrame(page, "overlay");
    await ext.settle(1500);
    // The frame sits in a closed shadow root: its owner element, through the protocol.
    const box = (await (await overlay.frameElement()).boundingBox())!;
    const shot = readPng(await page.screenshot({ clip: box }));
    // The transparent frame around the capsule shows the dark page (#202124), and the
    // capsule is dark: its edge left of the icon, the corners and along the bottom of the frame.
    const samples = [
      shot.at(16, 36),
      shot.at(2, 2),
      shot.at(shot.width - 2, 2),
      ...[0.3, 0.5, 0.7].map((f) => shot.at(Math.floor(shot.width * f), shot.height - 2)),
    ];
    for (const [r, g, b] of samples) expect(Math.max(r, g, b), `frame pixel ${r},${g},${b}`).toBeLessThanOrEqual(60);
  });
});

/**
 * A password sign-in held on its password page (the page answers 204 once):
 * the card shows its one running line.
 */
async function heldSignIn(ext: Ext) {
  const { page } = ext;
  let held = false;
  await page.route("**/multistep/password", async (route) => {
    if (route.request().method() === "POST" && !held) {
      held = true;
      await route.fulfill({ status: 204 });
    } else await route.continue();
  });
  await page.goto(`${ATLAS}/multistep`);
  const menu = await ext.openMenu(page, "#email");
  await ext.pickRow(menu, "Atlas Cloud");
  await expect
    .poll(async () => {
      const f = ext.findExtFrame(page, "overlay");
      return f ? await f.locator(".ov-tone-run").count().catch(() => 0) : 0;
    }, { timeout: 30_000 })
    .toBeGreaterThan(0);
  await ext.settle(700);
  return ext.findExtFrame(page, "overlay")!;
}

paired("signing_in_shows_one_line_and_nothing_else", async ({ ext }) => {
  const overlay = await heldSignIn(ext);
  // One line: the account, "Connexion…", x that cancels. No steps, no details, no bar.
  await expect(overlay.locator(".ov-tone-run .t1")).toHaveText(FX.atlas.email);
  await expect(overlay.locator(".ov-tone-run .t2")).toHaveText("Connexion…");
  await expect(overlay.locator(".ov-cancel")).toHaveAttribute("aria-label", "Annuler");
  await expect(overlay.locator(".ov-steps, .ov-details, .ov-bar")).toHaveCount(0);
});

paired.describe("english", () => {
  paired.use({ uiLang: "en" });

  paired("signing_in_line_in_english", async ({ ext }) => {
    const overlay = await heldSignIn(ext);
    await expect(overlay.locator(".ov-tone-run .t2")).toHaveText("Signing in…");
    await expect(overlay.locator(".ov-cancel")).toHaveAttribute("aria-label", "Cancel");
  });
});

// Real-site bench, 2026-11-21 (cloudflare.com): the card closed with x came back after a reload.
paired("card_closed_with_x_stays_closed_after_reload", async ({ ext }) => {
  const { page } = ext;
  await page.goto(`${ATLAS}/login`);
  const overlay = await ext.extFrame(page, "overlay");
  await ext.settle();
  await overlay.locator(".ov-pill .ov-close").click();
  await expect.poll(() => ext.findExtFrame(page, "overlay")).toBeUndefined();
  await page.reload();
  await page.locator("#email").waitFor();
  // Long enough for the page to be read and the card to come back if it were going to.
  await new Promise((r) => setTimeout(r, 4_000));
  expect(ext.findExtFrame(page, "overlay")).toBeUndefined();
});
