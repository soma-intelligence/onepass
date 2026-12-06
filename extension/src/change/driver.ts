// "Changer pour moi": the driver loop (spec 2026-12-04, 4.2 and 4.3). It reads each frame through
// the page agent (`agent.ts`) and decides the next step. The host (Cleon's WKWebView, or
// Playwright in the lab) moves the bytes, keeps the vault and talks to the user.
//
// Order that matters: the new password is saved in the vault (`host.save`) before the change form
// is ever submitted. A crash at any point leaves both passwords in the vault.

import type { Detected, PageState } from "./agent";

/** One frame of the page, with the agent loaded. */
export interface AgentFrame {
  detect(): Promise<Detected | null>;
  fillLogin(username: string, password: string): Promise<boolean>;
  fillChange(current: string, next: string): Promise<boolean>;
  fillOtp(code: string): Promise<boolean>;
  submit(): Promise<boolean>;
}

/** Why the user takes over. */
export type HandOver = "captcha" | "otp" | "email" | "no_form" | "rejected" | "left_site" | "stuck";

export interface ChangeHost {
  /** Origin the change starts from (`https://<item host>`); `inMission` keeps the page on its site. */
  readonly origin: string;
  readonly username: string;
  readonly current: string;
  goto(url: string): Promise<void>;
  url(): string;
  frames(): Promise<AgentFrame[]>;
  sleep(ms: number): Promise<void>;
  /** The site's host is inside the mission (`site` or a subdomain). */
  inMission(url: string): boolean;
  /** A new password; `attempt` is 1, then 2 after a rejection (shorter, plainer). */
  newPassword(attempt: number): string;
  /** The current TOTP code when the item holds a secret, else null. */
  otp(): string | null;
  /** Save `next` as the item's password, old one to history, tag `onepass:pending-change`. */
  save(next: string): Promise<void>;
  /** Put the old password back as current (the site refused the new one). */
  rollback(): Promise<void>;
  /** The site took the new password: remove the tag. */
  confirm(): Promise<void>;
  /**
   * Show "À toi" for `reason` and wait. Resolves true when the page moved on (the CAPTCHA is
   * gone, the user typed the code), false when the user stops.
   */
  handOver(reason: HandOver): Promise<boolean>;
}

export type Outcome =
  | { result: "changed" }
  /** The new password is saved and was submitted, but the page did not say it worked. */
  | { result: "unclear" }
  /** Waiting on the user (email link). The tag stays; the new password is current. */
  | { result: "pending"; reason: HandOver }
  | { result: "handed_over"; reason: HandOver }
  | { result: "failed"; reason: string };

/** Most steps of one change (a step is one look at the page). */
export const MAX_STEPS = 120;
/** Pause between two looks. */
export const STEP_MS = 250;
/** Looks with nothing recognised before giving up (about 4 s). */
export const MAX_UNKNOWN = 16;

const PRIORITY: readonly PageState[] = ["captcha", "email_wait", "success", "error", "otp", "change", "login"];

async function look(host: ChangeHost): Promise<{ frame: AgentFrame; seen: Detected } | null> {
  let best: { frame: AgentFrame; seen: Detected; rank: number } | null = null;
  for (const frame of await host.frames()) {
    const seen = await frame.detect().catch(() => null);
    if (!seen || seen.state === "unknown") continue;
    const rank = PRIORITY.indexOf(seen.state);
    if (!best || rank < best.rank) best = { frame, seen, rank };
  }
  return best;
}

export async function changePassword(host: ChangeHost): Promise<Outcome> {
  await host.goto(`${host.origin}/.well-known/change-password`);
  let attempt = 1;
  let next: string | null = null;
  let saved = false;
  let submitted = false;
  let logins = 0;
  let unknown = 0;
  let lastAction = "";
  /** Page URL when the last action was taken: the same state on another page is a new step. */
  let actedAt = "";
  let here = "";
  const waiting = (action: string) => lastAction === action && actedAt === here;

  for (let step = 0; step < MAX_STEPS; step++) {
    if (!host.inMission(host.url())) {
      if (saved && !submitted) await host.rollback();
      return { result: "handed_over", reason: "left_site" };
    }
    const found = await look(host);
    if (!found) {
      unknown += 1;
      if (unknown >= MAX_UNKNOWN) {
        if (submitted) return { result: "unclear" };
        if (saved) await host.rollback();
        return { result: "handed_over", reason: lastAction === "" ? "no_form" : "stuck" };
      }
      await host.sleep(STEP_MS);
      continue;
    }
    unknown = 0;
    const { frame, seen } = found;
    here = host.url();
    switch (seen.state) {
      case "captcha": {
        if (!(await host.handOver("captcha"))) return { result: "handed_over", reason: "captcha" };
        act("captcha");
        break;
      }
      case "email_wait":
        // The new password is current in the vault; the tag reminds the user.
        if (!submitted && saved) await host.rollback();
        return submitted ? { result: "pending", reason: "email" } : { result: "handed_over", reason: "email" };
      case "success":
        if (submitted) {
          await host.confirm();
          return { result: "changed" };
        }
        if (saved) await host.rollback();
        return { result: "handed_over", reason: "stuck" };
      case "error": {
        if (!submitted) {
          if (saved) await host.rollback();
          return { result: "failed", reason: "login_rejected" };
        }
        // The site refused the new password: back to the old one, one more try, then the user.
        await host.rollback();
        saved = false;
        submitted = false;
        next = null;
        if (attempt >= 2) return { result: "handed_over", reason: "rejected" };
        attempt += 1;
        if (await fillAndSubmitChange(frame)) act("change");
        break;
      }
      case "otp": {
        const code = host.otp();
        if (code === null) {
          if (!(await host.handOver("otp"))) return { result: "handed_over", reason: "otp" };
        } else if (!waiting("otp")) {
          await frame.fillOtp(code);
          await frame.submit();
          act("otp");
        }
        break;
      }
      case "change": {
        if (waiting("change") && submitted) break; // waiting for the answer
        if (await fillAndSubmitChange(frame)) act("change");
        break;
      }
      case "login": {
        if (waiting("login")) break; // waiting for the answer
        logins += 1;
        if (logins > 3) {
          if (saved) await host.rollback();
          return { result: "failed", reason: "login_loop" };
        }
        await frame.fillLogin(host.username, host.current);
        await frame.submit();
        act("login");
        break;
      }
      default:
        break;
    }
    await host.sleep(STEP_MS);
  }
  if (submitted) return { result: "unclear" };
  if (saved) await host.rollback();
  return { result: "handed_over", reason: "stuck" };

  function act(action: string): void {
    lastAction = action;
    actedAt = here;
  }

  async function fillAndSubmitChange(frame: AgentFrame): Promise<boolean> {
    next = host.newPassword(attempt);
    // Save first: from here on the vault holds both passwords.
    await host.save(next);
    saved = true;
    if (!(await frame.fillChange(host.current, next))) {
      await host.rollback();
      saved = false;
      return false;
    }
    submitted = await frame.submit();
    return submitted;
  }
}
