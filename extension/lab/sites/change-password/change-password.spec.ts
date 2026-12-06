// The page agent and its driver against the five local sites (spec 2026-12-04, 4.4).
// The vault is a small in-memory stand-in with the same rules as Cleon's: the new password is
// saved (old one to history, tag set) before the change form is submitted.
import { expect, test, type Page } from "@playwright/test";
import { build } from "esbuild";
import { fileURLToPath } from "node:url";
import { changePassword, type AgentFrame, type ChangeHost, type HandOver } from "../../../src/change/driver.ts";
import { ChangeSite, OLD_PASSWORD, TOTP_SECRET, USERNAME, totp, type SiteId } from "./server.ts";

const PENDING = "onepass:pending-change";

let agentSource = "";
test.beforeAll(async () => {
  const out = await build({
    entryPoints: [fileURLToPath(new URL("../../../src/change/agent.ts", import.meta.url))],
    bundle: true,
    format: "iife",
    write: false,
    target: "es2022",
  });
  agentSource = out.outputFiles?.[0]?.text ?? "";
});

/** What the vault item holds during a run. */
class Item {
  password = OLD_PASSWORD;
  history: string[] = [];
  tags = new Set<string>();
  saves = 0;
}

interface Run {
  host: ChangeHost;
  item: Item;
  handOvers: HandOver[];
  /** Set by a test: what the "user" does when the agent hands over. */
  onHandOver: (reason: HandOver) => Promise<boolean>;
}

function labHost(page: Page, site: ChangeSite, opts: { withTotp?: boolean } = {}): Run {
  const item = new Item();
  const current = item.password;
  const run: Run = {
    item,
    handOvers: [],
    onHandOver: async () => false,
    host: {
      origin: site.origin,
      username: USERNAME,
      current,
      goto: async (url) => {
        await page.goto(url);
      },
      url: () => page.url(),
      inMission: (url) => new URL(url).origin === site.origin,
      frames: async () =>
        page.frames().map(
          (f): AgentFrame => ({
            detect: () => f.evaluate(() => window.__cleonChange?.detect() ?? null).catch(() => null),
            fillLogin: (u, p) => f.evaluate(([u, p]) => window.__cleonChange!.fillLogin(u, p), [u, p] as const),
            fillChange: (c, n) => f.evaluate(([c, n]) => window.__cleonChange!.fillChange(c, n), [c, n] as const),
            fillOtp: (code) => f.evaluate((code) => window.__cleonChange!.fillOtp(code), code),
            submit: () => f.evaluate(() => window.__cleonChange!.submit()),
          }),
        ),
      sleep: (ms) => page.waitForTimeout(ms),
      newPassword: (attempt) =>
        attempt === 1 ? "Nv-" + "x7Kp2-qW9m".repeat(3) : "Nv2-Rt5-pL8-zQ3",
      otp: () => (opts.withTotp ? totp(TOTP_SECRET) : null),
      save: async (next) => {
        item.history.push(item.password);
        item.password = next;
        item.tags.add(PENDING);
        item.saves += 1;
      },
      rollback: async () => {
        const old = item.history.pop();
        if (old !== undefined) item.password = old;
        item.tags.delete(PENDING);
      },
      confirm: async () => {
        item.tags.delete(PENDING);
      },
      handOver: async (reason) => {
        run.handOvers.push(reason);
        return run.onHandOver(reason);
      },
    },
  };
  return run;
}

async function signIn(page: Page, site: ChangeSite, password: string): Promise<boolean> {
  const res = await page.request.post(`${site.origin}/login`, {
    form: { email: USERNAME, password },
    maxRedirects: 0,
  });
  return res.status() === 303;
}

for (const id of [1, 2, 3] as SiteId[]) {
  test(`site ${id} changes the password end to end`, async ({ page }) => {
    const site = new ChangeSite(id);
    await site.start();
    try {
      await page.addInitScript(agentSource);
      const run = labHost(page, site);
      const outcome = await changePassword(run.host);
      expect(outcome).toEqual({ result: "changed" });
      expect(run.item.tags.has(PENDING)).toBe(false);
      expect(run.item.history).toEqual([OLD_PASSWORD]);
      expect(site.accepts(run.item.password)).toBe(true);
      expect(await signIn(page, site, run.item.password)).toBe(true);
      expect(run.handOvers).toEqual([]);
      if (id === 3) expect(run.item.password.length).toBeLessThanOrEqual(24);
    } finally {
      await site.stop();
    }
  });
}

test("site 4 fills the item's TOTP code", async ({ page }) => {
  const site = new ChangeSite(4);
  await site.start();
  try {
    await page.addInitScript(agentSource);
    const run = labHost(page, site, { withTotp: true });
    expect(await changePassword(run.host)).toEqual({ result: "changed" });
    expect(site.accepts(run.item.password)).toBe(true);
    expect(run.handOvers).toEqual([]);
  } finally {
    await site.stop();
  }
});

test("site 4 without a secret hands the code over", async ({ page }) => {
  const site = new ChangeSite(4);
  await site.start();
  try {
    await page.addInitScript(agentSource);
    const run = labHost(page, site);
    const outcome = await changePassword(run.host);
    expect(outcome).toEqual({ result: "handed_over", reason: "otp" });
    expect(run.item.password).toBe(OLD_PASSWORD);
    expect(site.accepts(OLD_PASSWORD)).toBe(true);
  } finally {
    await site.stop();
  }
});

test("site 5 hands over at the CAPTCHA, then at the email step", async ({ page }) => {
  const site = new ChangeSite(5);
  await site.start();
  try {
    await page.addInitScript(agentSource);
    const run = labHost(page, site);
    run.onHandOver = async (reason) => {
      if (reason !== "captcha") return false;
      // Nothing reached the CAPTCHA before the user.
      expect(site.state.captchaClicks).toBe(0);
      expect(run.item.saves).toBe(0);
      await page.locator("#robot-box").click();
      await expect(page.locator("#robot")).toHaveCount(0);
      return true;
    };
    const outcome = await changePassword(run.host);
    expect(run.handOvers).toEqual(["captcha"]);
    expect(outcome).toEqual({ result: "pending", reason: "email" });
    // The new password is current in the vault, tagged, the old one in history.
    expect(run.item.tags.has(PENDING)).toBe(true);
    expect(run.item.history).toEqual([OLD_PASSWORD]);
    expect(site.state.pendingEmail).toBe(run.item.password);
    expect(site.state.captchaClicks).toBe(1);
    site.confirmEmail();
    expect(site.accepts(run.item.password)).toBe(true);
  } finally {
    await site.stop();
  }
});

test("submit is refused while a CAPTCHA asks", async ({ page }) => {
  const site = new ChangeSite(5);
  await site.start();
  try {
    await page.addInitScript(agentSource);
    await signIn(page, site, OLD_PASSWORD);
    await page.goto(`${site.origin}/login`);
    await page.fill("input[name=email]", USERNAME);
    await page.fill("input[name=password]", OLD_PASSWORD);
    await page.click("button[type=submit]");
    await page.waitForURL(/account\/password/);
    expect(await page.evaluate(() => window.__cleonChange!.detect().state)).toBe("captcha");
    expect(await page.evaluate(() => window.__cleonChange!.submit())).toBe(false);
    expect(site.state.captchaClicks).toBe(0);
  } finally {
    await site.stop();
  }
});
