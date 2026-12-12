// org-billing routes (OP-34, spec 5.2). Served under /org-billing; the path
// after it is routed, and a bare /v1/... works too.
//
//   POST /v1/checkout              form of the Business page: 303 to Stripe Checkout
//   GET  /v1/checkout/{session}    success page: the invite code once paid
//   POST /v1/stripe/webhook        Stripe events, signed
//   POST /v1/cron/seats            pg_cron, Bearer cron key: seat counts to Stripe
//   GET  /v1/orgs/{id}/standing    the app: billing standing of an organisation
//
// Never logged: the invite code, an email, a key. Error lines carry the
// error's name only (a message can echo input) and, in the cron, the
// subscription id.
import { cronAuthorized, unauthorized } from "../_shared/cron.ts";
import { open, seal } from "./seal.ts";
import type { BillingStore } from "./store.ts";
import { type StripeGateway, UntrackedStatusError } from "./stripe.ts";

export interface RouteDeps {
  store: BillingStore;
  stripe: StripeGateway;
  sealKey: CryptoKey;
  cronKey: string;
  successUrl: string;
  cancelUrl: string;
  /** The mailbox server address shown to the buyer (MAILBOX_PUBLIC_URL). */
  serverUrl: string;
  /** 32 random bytes for an invite code. */
  mintToken: () => Uint8Array;
  log: (m: string) => void;
  /** The clock of the seat sync; the real time when unset. */
  now?: () => Date;
}

const PREFIX = "/org-billing";
const FORM_MAX = 4 * 1024;
const WEBHOOK_MAX = 512 * 1024;
const SESSION = /^cs_(test|live)_[A-Za-z0-9]{10,200}$/;
const ORG = /^[0-9a-f]{32}$/;
const SEATS = /^[0-9]{1,4}$/;
/** The cron runs daily: a decrease goes to Stripe only this close to the renewal. */
const DECREASE_WINDOW_MS = 2 * 86_400_000;

class TooLarge extends Error {}
class BadBody extends Error {}

function hex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

function unhex(s: string): Uint8Array {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

function json(status: number, body: unknown, noStore = false): Response {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (noStore) headers["cache-control"] = "no-store";
  return new Response(JSON.stringify(body), { status, headers });
}

function status(code: number, headers: Record<string, string> = {}): Response {
  return new Response(null, { status: code, headers });
}

function errName(e: unknown): string {
  return e instanceof Error ? e.name : typeof e;
}

/** The body as text, refused past `max` bytes (declared or read). */
async function readText(req: Request, max: number): Promise<string> {
  const declared = req.headers.get("content-length");
  if (declared !== null && Number(declared) > max) throw new TooLarge();
  if (!req.body) return "";
  const reader = req.body.getReader();
  const parts: Uint8Array[] = [];
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.length;
    if (n > max) {
      await reader.cancel().catch(() => {});
      throw new TooLarge();
    }
    parts.push(value);
  }
  const all = new Uint8Array(n);
  let at = 0;
  for (const p of parts) {
    all.set(p, at);
    at += p.length;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(all);
  } catch {
    throw new BadBody();
  }
}

/** The Stripe id of a field that may be expanded into an object. */
function idOf(v: unknown): string | null {
  if (typeof v === "string") return v;
  if (v && typeof v === "object" && typeof (v as { id?: unknown }).id === "string") return (v as { id: string }).id;
  return null;
}

/** Whitespace or a control character: never part of an address a buyer types. */
function hasSpaceOrControl(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c <= 0x20 || c === 0x7f || c === 0xa0 || c === 0x2028 || c === 0x2029) return true;
  }
  return false;
}

async function sha256(s: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
}

type Handler = (req: Request, groups: string[]) => Promise<Response>;

export function handler(deps: RouteDeps): (req: Request) => Promise<Response> {
  async function checkout(req: Request): Promise<Response> {
    const type = req.headers.get("content-type") ?? "";
    if (!/^application\/x-www-form-urlencoded\s*(;|$)/i.test(type)) return status(400);
    const form = new URLSearchParams(await readText(req, FORM_MAX));
    const seatsText = form.get("seats") ?? "";
    const email = form.get("email") ?? "";
    if (!SEATS.test(seatsText)) return status(400);
    const seats = Number(seatsText);
    if (seats < 1 || seats > 1000) return status(400);
    if (email.length < 3 || email.length > 254 || !email.includes("@") || hasSpaceOrControl(email)) {
      return status(400);
    }
    let url: string;
    try {
      url = await deps.stripe.createCheckout({
        seats,
        email,
        successUrl: deps.successUrl,
        cancelUrl: deps.cancelUrl,
      });
    } catch (e) {
      deps.log(`org-billing: checkout creation failed (${errName(e)})`);
      return status(500);
    }
    return status(303, { location: url });
  }

  async function claim(_req: Request, [session]: string[]): Promise<Response> {
    if (!SESSION.test(session)) return status(404);
    const c = await deps.store.claim(session);
    switch (c.state) {
      case "pending":
        return json(202, { pending: true }, true);
      case "created":
        return json(200, { created: true }, true);
      case "expired":
        return status(410, { "cache-control": "no-store" });
      case "ready": {
        // Ready without a sealed code cannot happen (the code is erased only
        // with the organisation or past the invite): treat it as gone.
        if (!c.sealed) return status(410, { "cache-control": "no-store" });
        const invite = await open(deps.sealKey, c.sealed);
        return json(200, { invite, server_url: deps.serverUrl }, true);
      }
    }
  }

  /** Writes what the event says; false when it is left alone (untracked status). */
  async function process(type: string, object: Record<string, unknown>): Promise<boolean> {
    if (type === "checkout.session.completed") {
      const session = typeof object.id === "string" ? object.id : null;
      const subId = idOf(object.subscription);
      if (object.mode !== "subscription" || object.payment_status !== "paid" || !session || !subId) return true;
      const sub = await deps.stripe.subscription(subId);
      // Another subscription product of the same Stripe account: not ours,
      // acknowledged without a row or an invitation.
      if (!sub.business) return true;
      const raw = deps.mintToken();
      if (raw.length !== 32) throw new Error("mintToken must give 32 bytes");
      const code = "inv-" + hex(raw);
      await deps.store.recordCheckout({
        session,
        customer: sub.customer,
        subscription: sub.id,
        status: sub.status,
        seats: sub.seats,
        periodEnd: sub.periodEnd,
        inviteHash: await sha256(code),
        inviteSealed: await seal(deps.sealKey, code),
      });
      return true;
    }
    if (
      type === "customer.subscription.created" || type === "customer.subscription.updated" ||
      type === "customer.subscription.deleted"
    ) {
      const subId = idOf(object.id);
      if (!subId) return true;
      // The current state, not the event's: events arrive out of order.
      const sub = await deps.stripe.subscription(subId);
      await deps.store.applySubscription({
        subscription: sub.id,
        status: sub.status,
        seats: sub.seats,
        periodEnd: sub.periodEnd,
        endedAt: sub.endedAt,
      });
      return true;
    }
    return false;
  }

  async function webhook(req: Request): Promise<Response> {
    const body = await readText(req, WEBHOOK_MAX);
    let ev: { id: string; type: string; object: Record<string, unknown> };
    try {
      ev = await deps.stripe.verify(body, req.headers.get("stripe-signature"));
    } catch {
      return status(400);
    }
    try {
      if (await deps.store.eventKnown(ev.id)) return json(200, { received: true });
      const handled = await process(ev.type, ev.object);
      // Marked only once processed: a failure above is a 500 and Stripe retries.
      if (handled) await deps.store.eventSeen(ev.id);
      return json(200, { received: true });
    } catch (e) {
      if (e instanceof UntrackedStatusError) {
        // incomplete or paused: nothing to write, nothing to retry.
        return json(200, { received: true });
      }
      deps.log(`org-billing: webhook ${ev.type} failed (${errName(e)})`);
      return status(500);
    }
  }

  async function seats(req: Request): Promise<Response> {
    if (!(await cronAuthorized(req.headers.get("authorization"), deps.cronKey))) return unauthorized();
    const jobs = await deps.store.seatJobs();
    let updated = 0;
    let failed = 0;
    const now = (deps.now ?? (() => new Date()))();
    for (const job of jobs) {
      const target = Math.max(1, job.seatsNow);
      if (target === job.seatsBilled) continue;
      try {
        // Stripe's current quantity decides: the buyer may have changed it.
        const sub = await deps.stripe.subscription(job.subscription);
        let held = sub.seats;
        let changed = false;
        if (target > sub.seats) {
          // A raise is billed now, prorated.
          await deps.stripe.setQuantity(sub.itemId, target, true);
          held = target;
          changed = true;
        } else if (target < sub.seats && sub.periodEnd.getTime() - now.getTime() < DECREASE_WINDOW_MS) {
          // A decrease waits for the renewal (spec D3, ruling R10): lowering
          // mid-period credits nothing, and the next raise would be billed
          // again for seats already paid. Applied in the last two days, it
          // only shapes the next invoice.
          await deps.stripe.setQuantity(sub.itemId, target, false);
          held = target;
          changed = true;
        }
        // The stored count follows what Stripe holds, not the target.
        if (held !== job.seatsBilled) {
          await deps.store.setSeats(job.subscription, held);
          changed = true;
        }
        if (changed) updated++;
      } catch (e) {
        if (e instanceof UntrackedStatusError) {
          // incomplete or paused: skipped, counted neither updated nor failed.
          deps.log(`org-billing: seats skipped for ${job.subscription} (status not tracked)`);
          continue;
        }
        failed++;
        deps.log(`org-billing: seats failed for ${job.subscription} (${errName(e)})`);
      }
    }
    return json(200, { updated, failed });
  }

  async function standing(_req: Request, [id]: string[]): Promise<Response> {
    if (!ORG.test(id)) return status(404, { "cache-control": "no-store" });
    const s = await deps.store.standing(unhex(id));
    if (!s) return status(404, { "cache-control": "no-store" });
    return json(200, {
      status: s.status,
      grace_until: s.graceUntil ? s.graceUntil.toISOString() : null,
      period_end: s.periodEnd ? s.periodEnd.toISOString() : null,
    }, true);
  }

  const routes: { re: RegExp; methods: Record<string, Handler> }[] = [
    { re: /^\/v1\/checkout$/, methods: { POST: checkout } },
    { re: /^\/v1\/checkout\/([^/]+)$/, methods: { GET: claim } },
    { re: /^\/v1\/stripe\/webhook$/, methods: { POST: webhook } },
    { re: /^\/v1\/cron\/seats$/, methods: { POST: seats } },
    { re: /^\/v1\/orgs\/([^/]+)\/standing$/, methods: { GET: standing } },
  ];

  return async (req) => {
    try {
      let path = new URL(req.url).pathname;
      if (path.startsWith(PREFIX + "/")) path = path.slice(PREFIX.length);
      for (const r of routes) {
        const m = r.re.exec(path);
        if (!m) continue;
        const run = r.methods[req.method];
        if (!run) return status(405, { allow: Object.keys(r.methods).join(", ") });
        return await run(req, m.slice(1));
      }
      return status(404);
    } catch (e) {
      if (e instanceof TooLarge) return status(413);
      if (e instanceof BadBody) return status(400);
      deps.log(`org-billing: unexpected failure (${errName(e)})`);
      return status(500);
    }
  };
}
