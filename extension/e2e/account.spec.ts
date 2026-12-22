// The account a page is for, and the vault a profile puts first (spec
// 2026-12-21, 3.4), on the real native host: two logins are saved for the
// provider, one in each vault, and only the order may change. The page's
// address leaves it as a salted hash.
import type { Page } from "@playwright/test";
import { type Ext, expect, paired } from "./fixtures";
import { FX } from "./server";

const GOOGLE = "https://accounts.google.com";
const PERSO = { title: "Google perso", ...FX.googlePerso };
const PRO = { title: "Google pro", ...FX.googlePro };
/** content/icon.ts: a 20 px icon, 6 px inside the field's right edge. */
const ICON_CENTER_FROM_RIGHT = 6 + 10;
const VAULT_FIRST = "Coffre en premier dans ce profil";

/** The user types the address by hand; the next page shows it as text over a lone password field. */
async function toPasswordStep(page: Page, email: string): Promise<void> {
  await page.goto(`${GOOGLE}/signin/identifier`);
  await page.locator("#identifier-email").fill(email);
  await page.locator("#next").click();
  await expect(page).toHaveURL(`${GOOGLE}/signin/password`);
  await expect(page.locator("#who")).toHaveText(email);
}

/** Titles of the menu's logins under `selector`, in order. */
async function menuTitles(ext: Ext, page: Page, selector: string): Promise<string[]> {
  const menu = await ext.openMenu(page, selector);
  const titles = menu.locator("button.row .t1").filter({ hasText: /^Google / });
  await expect(titles).toHaveCount(2);
  return titles.allTextContents();
}

/** Picks `label` in the popup's control, as the user does, and closes the popup. */
async function vaultFirst(ext: Ext, label: string): Promise<void> {
  const popup = await ext.context.newPage();
  await popup.goto(`chrome-extension://${ext.id}/popup.html`);
  const control = popup.getByRole("combobox", { name: VAULT_FIRST });
  await expect(control).toBeVisible();
  await expect(control.locator("option")).toHaveText(["Auto", "Personnel", "Atlas"]);
  await control.selectOption({ label });
  await expect(control.locator("option:checked")).toHaveText(label);
  await expect.poll(async () => Object.keys(await kept(ext)).length).toBe(label === "Auto" ? 0 : 1);
  await popup.close();
}

/** What this profile's storage holds of the choice: a vault's id, nothing else. */
async function kept(ext: Ext): Promise<Record<string, unknown>> {
  return (await ext.worker()).evaluate(() => chrome.storage.local.get("preferred_vault"));
}

for (const { who, account, other } of [
  { who: "perso", account: PERSO, other: PRO },
  { who: "pro", account: PRO, other: PERSO },
]) {
  paired(`account_shown_on_the_password_step_comes_first_${who}`, async ({ ext }) => {
    const { page } = ext;
    await toPasswordStep(page, account.email);
    // The card that shows by itself, then the menu the user opens: the page's account first in both.
    const overlay = await ext.extFrame(page, "overlay");
    await expect(overlay.locator(".ov-pill .t1")).toHaveText(account.email);
    expect(await menuTitles(ext, page, "#password")).toEqual([account.title, other.title]);
    // Nothing was written without a click.
    await expect(page.locator("#password")).toHaveValue("");
    await page.keyboard.press("Escape");
    await expect.poll(() => ext.findExtFrame(page, "menu")).toBeUndefined();

    // One click on the icon: no menu to choose from, that account's password.
    await ext.settle(600);
    const box = (await page.locator("#password").boundingBox())!;
    await page.mouse.click(box.x + box.width - ICON_CENTER_FROM_RIGHT, box.y + box.height / 2);
    await expect.poll(() => ext.server.providerSignIns, { timeout: 30_000 }).toEqual([account.email]);
    // The address is in no line of the host's journal.
    expect(ext.audit()).toContain("plan_fill");
    expect(ext.audit()).not.toContain(account.email);
  });
}

paired("vault_first_in_this_profile_orders_the_menu", async ({ ext }) => {
  const { page } = ext;
  expect(await kept(ext)).toEqual({});
  await vaultFirst(ext, "Atlas");
  await page.goto(`${GOOGLE}/signin/identifier`);
  expect(await menuTitles(ext, page, "#identifier-email")).toEqual([PRO.title, PERSO.title]);

  // Kept in this profile: the worker, stopped as the browser does when idle, says it again.
  await ext.stopWorker();
  await page.goto(`${GOOGLE}/signin/identifier`);
  expect(await menuTitles(ext, page, "#identifier-email")).toEqual([PRO.title, PERSO.title]);

  // The other vault, at once.
  await vaultFirst(ext, "Personnel");
  await page.goto(`${GOOGLE}/signin/identifier`);
  expect(await menuTitles(ext, page, "#identifier-email")).toEqual([PERSO.title, PRO.title]);

  // The account the page shows weighs more than the vault.
  await toPasswordStep(page, PRO.email);
  expect(await menuTitles(ext, page, "#password")).toEqual([PRO.title, PERSO.title]);
  await vaultFirst(ext, "Auto");
});
