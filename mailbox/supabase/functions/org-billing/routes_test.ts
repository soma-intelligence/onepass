import { assert, assertEquals, assertMatch } from "@std/assert";
import { handler, type RouteDeps } from "./routes.ts";
import { open, sealKey } from "./seal.ts";
import type { BillingStore, CheckoutRecord, SubscriptionUpdate } from "./store.ts";
import { type StripeGateway, type SubscriptionState, UntrackedStatusError } from "./stripe.ts";

const CRON = "c".repeat(40);
const SERVER = "https://mailbox.example.test/functions/v1/mailbox";
const SESSION = "cs_test_a1B2c3D4e5F6g7H8";
const ORG = "00112233445566778899aabbccddeeff";
const KEY_B64 = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));

function hex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(s: string): Promise<string> {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))));
}

interface Row {
  record: CheckoutRecord;
  org: string | null;
  expired: boolean;
  status: string;
  seats: number;
  periodEnd: Date;
  graceUntil: Date | null;
}

class MemStore implements BillingStore {
  rows: Row[] = [];
  seen = new Set<string>();
  calls: string[] = [];
  failRecord = false;
  failSetSeats = new Set<string>();

  recordCheckout(r: CheckoutRecord): Promise<void> {
    this.calls.push("recordCheckout");
    if (this.failRecord) return Promise.reject(new Error("db down"));
    if (!this.rows.some((x) => x.record.session === r.session)) {
      this.rows.push({
        record: r,
        org: null,
        expired: false,
        status: r.status,
        seats: r.seats,
        periodEnd: r.periodEnd,
        graceUntil: null,
      });
    }
    return Promise.resolve();
  }
  applySubscription(u: SubscriptionUpdate): Promise<boolean> {
    this.calls.push("applySubscription");
    const row = this.rows.find((x) => x.record.subscription === u.subscription);
    if (!row) return Promise.resolve(false);
    row.status = u.status;
    row.seats = u.seats;
    row.periodEnd = u.periodEnd;
    row.graceUntil = u.status === "canceled" ? new Date((u.endedAt ?? new Date()).getTime() + 14 * 86400_000) : null;
    return Promise.resolve(true);
  }
  eventKnown(id: string): Promise<boolean> {
    this.calls.push("eventKnown");
    return Promise.resolve(this.seen.has(id));
  }
  eventSeen(id: string): Promise<boolean> {
    this.calls.push("eventSeen");
    const had = this.seen.has(id);
    this.seen.add(id);
    return Promise.resolve(had);
  }
  claim(session: string) {
    const row = this.rows.find((x) => x.record.session === session);
    if (!row) return Promise.resolve({ state: "pending" as const, sealed: null });
    if (row.org) return Promise.resolve({ state: "created" as const, sealed: null });
    if (row.expired) return Promise.resolve({ state: "expired" as const, sealed: null });
    return Promise.resolve({ state: "ready" as const, sealed: row.record.inviteSealed });
  }
  standing(org: Uint8Array) {
    const row = this.rows.find((x) => x.org === hex(org));
    if (!row) return Promise.resolve(null);
    return Promise.resolve({ status: row.status, graceUntil: row.graceUntil, periodEnd: row.periodEnd });
  }
  jobs: { subscription: string; seatsBilled: number; seatsNow: number }[] = [];
  seatJobs() {
    return Promise.resolve(this.jobs);
  }
  setSeats(subscription: string, seats: number): Promise<void> {
    if (this.failSetSeats.has(subscription)) return Promise.reject(new Error("db down"));
    this.calls.push(`setSeats ${subscription} ${seats}`);
    return Promise.resolve();
  }
}

type FakeEvent = { id: string; type: string; object: Record<string, unknown> };

class MemStripe implements StripeGateway {
  subs = new Map<string, SubscriptionState | "untracked" | "error">();
  checkouts: { seats: number; email: string; successUrl: string; cancelUrl: string }[] = [];
  quantities: { itemId: string; seats: number; raise: boolean }[] = [];
  failQuantity = new Set<string>();
  /** signature -> event; any other signature is refused. */
  events = new Map<string, FakeEvent>();

  createCheckout(p: { seats: number; email: string; successUrl: string; cancelUrl: string }): Promise<string> {
    this.checkouts.push(p);
    return Promise.resolve("https://checkout.stripe.com/c/pay/" + SESSION);
  }
  subscription(id: string): Promise<SubscriptionState> {
    const s = this.subs.get(id);
    if (s === "untracked") return Promise.reject(new UntrackedStatusError("incomplete"));
    if (!s || s === "error") return Promise.reject(new Error("stripe unreachable"));
    return Promise.resolve({ ...s });
  }
  setQuantity(itemId: string, seats: number, raise: boolean): Promise<void> {
    if (this.failQuantity.has(itemId)) return Promise.reject(new Error("stripe refused"));
    this.quantities.push({ itemId, seats, raise });
    return Promise.resolve();
  }
  verify(body: string, signature: string | null): Promise<FakeEvent> {
    const ev = signature ? this.events.get(signature) : undefined;
    if (!ev || body !== JSON.stringify(ev)) return Promise.reject(new Error("bad signature"));
    return Promise.resolve(ev);
  }
}

function sub(id: string, over: Partial<SubscriptionState> = {}): SubscriptionState {
  return {
    id,
    customer: "cus_" + id,
    status: "active",
    seats: 5,
    periodEnd: new Date("2027-12-04T00:00:00Z"),
    endedAt: null,
    itemId: "si_" + id,
    business: true,
    ...over,
  };
}

interface Env {
  store: MemStore;
  stripe: MemStripe;
  logs: string[];
  minted: string[];
  handle: (req: Request) => Promise<Response>;
  key: CryptoKey;
}

/** The cron's clock in these tests: far from the 2027-12-04 renewal of sub(). */
const NOW = new Date("2027-03-01T00:00:00Z");

async function env(now: Date = NOW): Promise<Env> {
  const store = new MemStore();
  const stripe = new MemStripe();
  const logs: string[] = [];
  const minted: string[] = [];
  const key = await sealKey(KEY_B64);
  let n = 0;
  const deps: RouteDeps = {
    store,
    stripe,
    sealKey: key,
    cronKey: CRON,
    successUrl: "https://somalabs.me/onepass/business/welcome",
    cancelUrl: "https://somalabs.me/onepass/business",
    serverUrl: SERVER,
    mintToken: () => {
      const b = new Uint8Array(32).fill(++n);
      minted.push("inv-" + hex(b));
      return b;
    },
    log: (m) => logs.push(m),
    now: () => now,
  };
  return { store, stripe, logs, minted, handle: handler(deps), key };
}

const BASE = "http://localhost/org-billing";

function form(fields: Record<string, string>): Request {
  return new Request(BASE + "/v1/checkout", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(fields).toString(),
  });
}

let sigN = 0;
function webhook(e: Env, ev: FakeEvent, signature?: string): Request {
  const sig = signature ?? `t=1,v1=${++sigN}`;
  if (signature === undefined) e.stripe.events.set(sig, ev);
  return new Request(BASE + "/v1/stripe/webhook", {
    method: "POST",
    headers: { "stripe-signature": sig, "content-type": "application/json" },
    body: JSON.stringify(ev),
  });
}

function completed(id: string, subscription: string): FakeEvent {
  return {
    id,
    type: "checkout.session.completed",
    object: {
      id: SESSION,
      mode: "subscription",
      payment_status: "paid",
      subscription,
      customer: "cus_" + subscription,
    },
  };
}

function cron(e: Env, auth: string | null): Promise<Response> {
  const headers: Record<string, string> = {};
  if (auth !== null) headers.authorization = auth;
  return e.handle(new Request(BASE + "/v1/cron/seats", { method: "POST", headers }));
}

// ------------------------------------------------------------- checkout

Deno.test("checkout_redirects", async () => {
  const e = await env();
  const res = await e.handle(form({ seats: "3", email: "buyer@example.com" }));
  assertEquals(res.status, 303);
  assertEquals(res.headers.get("location"), "https://checkout.stripe.com/c/pay/" + SESSION);
  assertEquals(e.stripe.checkouts, [{
    seats: 3,
    email: "buyer@example.com",
    successUrl: "https://somalabs.me/onepass/business/welcome",
    cancelUrl: "https://somalabs.me/onepass/business",
  }]);
  // The bare /v1 prefix works too.
  const bare = await e.handle(
    new Request("http://localhost/v1/checkout", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "seats=1&email=a%40b.c",
    }),
  );
  assertEquals(bare.status, 303);
});

Deno.test("checkout_rejects_seats_0_and_1001", async () => {
  const e = await env();
  for (const seats of ["0", "1001", "-1", "2.5", "", "abc", "1e2", " 3"]) {
    const res = await e.handle(form({ seats, email: "buyer@example.com" }));
    assertEquals(res.status, 400, seats);
  }
  assertEquals((await e.handle(form({ seats: "1000", email: "buyer@example.com" }))).status, 303);
  assertEquals(e.stripe.checkouts.length, 1);
});

Deno.test("checkout_rejects_bad_email", async () => {
  const e = await env();
  for (const email of ["", "ab", "nobody.example.com", "a@" + "b".repeat(253), "a b@c.d", "a@b.c\n"]) {
    const res = await e.handle(form({ seats: "3", email }));
    assertEquals(res.status, 400, email);
  }
  const missing = await e.handle(form({ seats: "3" }));
  assertEquals(missing.status, 400);
  const json = await e.handle(
    new Request(BASE + "/v1/checkout", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ seats: 3, email: "buyer@example.com" }),
    }),
  );
  assertEquals(json.status, 400);
  const big = await e.handle(form({ seats: "3", email: "buyer@example.com", pad: "x".repeat(5000) }));
  assertEquals(big.status, 413);
  assertEquals(e.stripe.checkouts.length, 0);
});

// ---------------------------------------------------------------- claim

Deno.test("claim_pending_then_ready_then_created", async () => {
  const e = await env();
  const get = () => e.handle(new Request(`${BASE}/v1/checkout/${SESSION}`));
  let res = await get();
  assertEquals(res.status, 202);
  assertEquals(res.headers.get("cache-control"), "no-store");
  assertEquals(await res.json(), { pending: true });

  e.stripe.subs.set("sub_1", sub("sub_1"));
  assertEquals((await e.handle(webhook(e, completed("evt_1", "sub_1")))).status, 200);
  res = await get();
  assertEquals(res.status, 200);
  assertEquals(res.headers.get("cache-control"), "no-store");
  assertEquals(await res.json(), { invite: e.minted[0], server_url: SERVER });

  e.store.rows[0].org = ORG;
  res = await get();
  assertEquals(res.status, 200);
  assertEquals(await res.json(), { created: true });
});

Deno.test("claim_expired_410", async () => {
  const e = await env();
  e.stripe.subs.set("sub_1", sub("sub_1"));
  await e.handle(webhook(e, completed("evt_1", "sub_1")));
  e.store.rows[0].expired = true;
  const res = await e.handle(new Request(`${BASE}/v1/checkout/${SESSION}`));
  assertEquals(res.status, 410);
  assertEquals(res.headers.get("cache-control"), "no-store");
});

Deno.test("claim_bad_session_404", async () => {
  const e = await env();
  for (const s of ["cs_test_short", "cs_prod_a1B2c3D4e5F6", "sub_a1B2c3D4e5F6g7", "cs_test_a1B2c3D4e5-F6g7", "x"]) {
    const res = await e.handle(new Request(`${BASE}/v1/checkout/${s}`));
    assertEquals(res.status, 404, s);
  }
});

// -------------------------------------------------------------- webhook

Deno.test("webhook_bad_signature_400", async () => {
  const e = await env();
  e.stripe.subs.set("sub_1", sub("sub_1"));
  const res = await e.handle(webhook(e, completed("evt_1", "sub_1"), "t=1,v1=forged"));
  assertEquals(res.status, 400);
  const none = await e.handle(
    new Request(BASE + "/v1/stripe/webhook", { method: "POST", body: JSON.stringify(completed("evt_1", "sub_1")) }),
  );
  assertEquals(none.status, 400);
  assertEquals(e.store.calls, []);
});

Deno.test("webhook_completed_records_with_subscription_quantity", async () => {
  const e = await env();
  // The form asked for 3 seats; the buyer raised it to 5 on the Checkout page.
  await e.handle(form({ seats: "3", email: "buyer@example.com" }));
  e.stripe.subs.set("sub_1", sub("sub_1", { seats: 5 }));
  const res = await e.handle(webhook(e, completed("evt_1", "sub_1")));
  assertEquals(res.status, 200);
  assertEquals(e.store.rows.length, 1);
  const r = e.store.rows[0].record;
  assertEquals(r.seats, 5);
  assertEquals(r.session, SESSION);
  assertEquals(r.customer, "cus_sub_1");
  assertEquals(r.subscription, "sub_1");
  assertEquals(r.status, "active");
  assertEquals(r.periodEnd, new Date("2027-12-04T00:00:00Z"));
  const code = e.minted[0];
  assertMatch(code, /^inv-[0-9a-f]{64}$/);
  assertEquals(hex(r.inviteHash), await sha256Hex(code));
  assertEquals(await open(e.key, r.inviteSealed), code);
  assert(e.store.seen.has("evt_1"));
  // Not paid, or not a subscription: nothing is written.
  for (const object of [{ payment_status: "unpaid" }, { mode: "payment" }]) {
    const ev = completed("evt_x" + JSON.stringify(object), "sub_1");
    Object.assign(ev.object, { id: "cs_test_other0000000" }, object);
    assertEquals((await e.handle(webhook(e, ev))).status, 200);
  }
  assertEquals(e.store.rows.length, 1);
});

Deno.test("webhook_completed_other_product_ignored", async () => {
  const e = await env();
  e.stripe.subs.set("sub_k", sub("sub_k", { business: false }));
  const res = await e.handle(webhook(e, completed("evt_k", "sub_k")));
  assertEquals(res.status, 200);
  assertEquals(e.store.rows.length, 0);
  assertEquals(e.minted.length, 0);
  assert(!e.store.calls.includes("recordCheckout"));
  // Handled: marked seen, so a retry does not read Stripe again.
  assert(e.store.seen.has("evt_k"));
});

Deno.test("webhook_duplicate_ignored", async () => {
  const e = await env();
  e.stripe.subs.set("sub_1", sub("sub_1"));
  const ev = completed("evt_1", "sub_1");
  assertEquals((await e.handle(webhook(e, ev))).status, 200);
  e.store.calls = [];
  e.stripe.subs.set("sub_1", "error");
  const again = await e.handle(webhook(e, ev));
  assertEquals(again.status, 200);
  assertEquals(e.store.calls, ["eventKnown"]);
  assertEquals(e.minted.length, 1);
});

Deno.test("webhook_store_failure_500_and_not_marked_seen", async () => {
  const e = await env();
  e.stripe.subs.set("sub_1", sub("sub_1"));
  e.store.failRecord = true;
  const ev = completed("evt_1", "sub_1");
  assertEquals((await e.handle(webhook(e, ev))).status, 500);
  assert(!e.store.seen.has("evt_1"));
  // A Stripe failure is a 500 too, and not marked either.
  e.store.failRecord = false;
  e.stripe.subs.set("sub_1", "error");
  assertEquals((await e.handle(webhook(e, ev))).status, 500);
  assert(!e.store.seen.has("evt_1"));
  // Stripe retries: now it goes through.
  e.stripe.subs.set("sub_1", sub("sub_1"));
  assertEquals((await e.handle(webhook(e, ev))).status, 200);
  assert(e.store.seen.has("evt_1"));
  assertEquals(e.store.rows.length, 1);
});

Deno.test("webhook_untracked_status_acks_without_writing", async () => {
  const e = await env();
  e.stripe.subs.set("sub_1", "untracked");
  assertEquals((await e.handle(webhook(e, completed("evt_1", "sub_1")))).status, 200);
  const upd: FakeEvent = { id: "evt_2", type: "customer.subscription.updated", object: { id: "sub_1" } };
  assertEquals((await e.handle(webhook(e, upd))).status, 200);
  assertEquals(e.store.rows.length, 0);
  assert(!e.store.calls.includes("recordCheckout"));
  assert(!e.store.calls.includes("applySubscription"));
});

Deno.test("webhook_subscription_events_apply_current_state", async () => {
  const e = await env();
  e.stripe.subs.set("sub_1", sub("sub_1"));
  await e.handle(webhook(e, completed("evt_1", "sub_1")));
  for (const type of ["customer.subscription.created", "customer.subscription.updated"]) {
    e.stripe.subs.set("sub_1", sub("sub_1", { status: "past_due", seats: 7 }));
    const ev: FakeEvent = { id: "evt_" + type, type, object: { id: "sub_1", status: "active" } };
    assertEquals((await e.handle(webhook(e, ev))).status, 200);
    assertEquals(e.store.rows[0].status, "past_due");
    assertEquals(e.store.rows[0].seats, 7);
  }
  // An unknown subscription is acknowledged (no row yet) and marked seen.
  e.stripe.subs.set("sub_2", sub("sub_2"));
  const other: FakeEvent = { id: "evt_o", type: "customer.subscription.updated", object: { id: "sub_2" } };
  assertEquals((await e.handle(webhook(e, other))).status, 200);
  assert(e.store.seen.has("evt_o"));
  // Another type is ignored.
  const inv: FakeEvent = { id: "evt_i", type: "invoice.paid", object: { id: "in_1" } };
  e.store.calls = [];
  assertEquals((await e.handle(webhook(e, inv))).status, 200);
  assert(!e.store.calls.includes("applySubscription"));
});

Deno.test("webhook_out_of_order_uses_current_state", async () => {
  const e = await env();
  e.stripe.subs.set("sub_1", sub("sub_1"));
  await e.handle(webhook(e, completed("evt_1", "sub_1")));
  const ended = new Date("2026-12-10T00:00:00Z");
  e.stripe.subs.set("sub_1", sub("sub_1", { status: "canceled", endedAt: ended }));
  const del: FakeEvent = {
    id: "evt_del",
    type: "customer.subscription.deleted",
    object: { id: "sub_1", status: "canceled" },
  };
  assertEquals((await e.handle(webhook(e, del))).status, 200);
  // An older .updated (its payload says active) is delivered late.
  const old: FakeEvent = {
    id: "evt_old",
    type: "customer.subscription.updated",
    object: { id: "sub_1", status: "active" },
  };
  assertEquals((await e.handle(webhook(e, old))).status, 200);
  assertEquals(e.store.rows[0].status, "canceled");
  assertEquals(e.store.rows[0].graceUntil, new Date("2026-12-24T00:00:00Z"));
});

// ----------------------------------------------------------------- cron

Deno.test("cron_requires_key", async () => {
  const e = await env();
  assertEquals((await cron(e, null)).status, 401);
  assertEquals((await cron(e, "Bearer " + "d".repeat(40))).status, 401);
  assertEquals((await cron(e, CRON)).status, 401);
  const ok = await cron(e, "Bearer " + CRON);
  assertEquals(ok.status, 200);
  assertEquals(await ok.json(), { updated: 0, failed: 0 });
  const get = await e.handle(new Request(BASE + "/v1/cron/seats", { headers: { authorization: "Bearer " + CRON } }));
  assertEquals(get.status, 405);
});

Deno.test("cron_raise_prorates_lower_waits", async () => {
  const e = await env();
  e.store.jobs = [
    { subscription: "sub_up", seatsBilled: 5, seatsNow: 8 },
    { subscription: "sub_down", seatsBilled: 5, seatsNow: 2 },
    { subscription: "sub_same", seatsBilled: 4, seatsNow: 4 },
  ];
  e.stripe.subs.set("sub_up", sub("sub_up", { seats: 5 }));
  e.stripe.subs.set("sub_down", sub("sub_down", { seats: 5 }));
  e.stripe.subs.set("sub_same", sub("sub_same", { seats: 4 }));
  const res = await cron(e, "Bearer " + CRON);
  assertEquals(res.status, 200);
  assertEquals(await res.json(), { updated: 1, failed: 0 });
  // The decrease is nine months from renewal: nothing goes to Stripe.
  assertEquals(e.stripe.quantities, [{ itemId: "si_sub_up", seats: 8, raise: true }]);
  assertEquals(e.store.calls, ["setSeats sub_up 8"]);
});

Deno.test("cron_lower_far_from_renewal_skipped", async () => {
  // Paid 10 seats, 9 invitations not yet accepted: the count reads 1.
  const e = await env(new Date("2027-12-01T23:59:00Z")); // 2 days and a minute before renewal
  e.store.jobs = [{ subscription: "sub_1", seatsBilled: 10, seatsNow: 1 }];
  e.stripe.subs.set("sub_1", sub("sub_1", { seats: 10 }));
  const res = await cron(e, "Bearer " + CRON);
  assertEquals(await res.json(), { updated: 0, failed: 0 });
  assertEquals(e.stripe.quantities, []);
  assertEquals(e.store.calls, []);
});

Deno.test("cron_lower_near_renewal_applied_without_proration", async () => {
  const e = await env(new Date("2027-12-02T12:00:00Z")); // 36 hours before renewal
  e.store.jobs = [{ subscription: "sub_1", seatsBilled: 10, seatsNow: 3 }];
  e.stripe.subs.set("sub_1", sub("sub_1", { seats: 10 }));
  const res = await cron(e, "Bearer " + CRON);
  assertEquals(await res.json(), { updated: 1, failed: 0 });
  assertEquals(e.stripe.quantities, [{ itemId: "si_sub_1", seats: 3, raise: false }]);
  assertEquals(e.store.calls, ["setSeats sub_1 3"]);
  // Down to 0 members: billed at least 1.
  const z = await env(new Date("2027-12-03T00:00:00Z"));
  z.store.jobs = [{ subscription: "sub_1", seatsBilled: 4, seatsNow: 0 }];
  z.stripe.subs.set("sub_1", sub("sub_1", { seats: 4 }));
  await cron(z, "Bearer " + CRON);
  assertEquals(z.stripe.quantities, [{ itemId: "si_sub_1", seats: 1, raise: false }]);
});

Deno.test("cron_stripe_already_at_target_sends_nothing", async () => {
  const e = await env();
  // The buyer raised the quantity in Stripe; the stored count lags behind.
  e.store.jobs = [
    { subscription: "sub_1", seatsBilled: 5, seatsNow: 8 },
    { subscription: "sub_2", seatsBilled: 1, seatsNow: 0 },
  ];
  e.stripe.subs.set("sub_1", sub("sub_1", { seats: 8 }));
  e.stripe.subs.set("sub_2", sub("sub_2", { seats: 1 }));
  const res = await cron(e, "Bearer " + CRON);
  assertEquals(await res.json(), { updated: 1, failed: 0 });
  assertEquals(e.stripe.quantities, []);
  assertEquals(e.store.calls, ["setSeats sub_1 8"]);
});

Deno.test("cron_raise_after_skipped_decrease_sends_nothing", async () => {
  const e = await env();
  e.stripe.subs.set("sub_1", sub("sub_1", { seats: 10 }));
  // Night 1: 1 member of 10 paid seats. Skipped.
  e.store.jobs = [{ subscription: "sub_1", seatsBilled: 10, seatsNow: 1 }];
  await cron(e, "Bearer " + CRON);
  // Night 2: 9 members joined. Still under what Stripe holds: nothing to bill.
  e.store.jobs = [{ subscription: "sub_1", seatsBilled: 10, seatsNow: 9 }];
  await cron(e, "Bearer " + CRON);
  // Night 3: back to 10, equal to the stored count: Stripe is not even read.
  e.store.jobs = [{ subscription: "sub_1", seatsBilled: 10, seatsNow: 10 }];
  await cron(e, "Bearer " + CRON);
  assertEquals(e.stripe.quantities, []);
  assertEquals(e.store.calls, []);
  // Night 4: an eleventh member is a real raise.
  e.store.jobs = [{ subscription: "sub_1", seatsBilled: 10, seatsNow: 11 }];
  await cron(e, "Bearer " + CRON);
  assertEquals(e.stripe.quantities, [{ itemId: "si_sub_1", seats: 11, raise: true }]);
});

Deno.test("cron_stored_count_follows_stripe_on_skip", async () => {
  const e = await env();
  // Stored 6 but Stripe holds 9 (a missed webhook): a skipped decrease to 4 resyncs the store to 9.
  e.store.jobs = [{ subscription: "sub_1", seatsBilled: 6, seatsNow: 4 }];
  e.stripe.subs.set("sub_1", sub("sub_1", { seats: 9 }));
  const res = await cron(e, "Bearer " + CRON);
  assertEquals(await res.json(), { updated: 1, failed: 0 });
  assertEquals(e.stripe.quantities, []);
  assertEquals(e.store.calls, ["setSeats sub_1 9"]);
});

Deno.test("cron_one_failure_does_not_stop_others", async () => {
  const e = await env();
  e.store.jobs = [
    { subscription: "sub_a", seatsBilled: 2, seatsNow: 3 },
    { subscription: "sub_b", seatsBilled: 2, seatsNow: 3 },
    { subscription: "sub_c", seatsBilled: 2, seatsNow: 3 },
    { subscription: "sub_d", seatsBilled: 2, seatsNow: 3 },
    { subscription: "sub_e", seatsBilled: 2, seatsNow: 3 },
  ];
  e.stripe.subs.set("sub_a", "error");
  e.stripe.subs.set("sub_b", sub("sub_b", { seats: 2 }));
  e.stripe.failQuantity.add("si_sub_b");
  e.stripe.subs.set("sub_c", sub("sub_c", { seats: 2 }));
  e.store.failSetSeats.add("sub_c");
  e.stripe.subs.set("sub_d", "untracked");
  e.stripe.subs.set("sub_e", sub("sub_e", { seats: 2 }));
  const res = await cron(e, "Bearer " + CRON);
  assertEquals(res.status, 200);
  // sub_d (incomplete or paused in Stripe) is skipped: neither updated nor failed.
  assertEquals(await res.json(), { updated: 1, failed: 3 });
  assertEquals(e.store.calls, ["setSeats sub_e 3"]);
  for (const s of ["sub_a", "sub_b", "sub_c"]) assert(e.logs.some((l) => l.includes(s)), s);
});

// ------------------------------------------------------------- standing

Deno.test("standing_ok", async () => {
  const e = await env();
  e.stripe.subs.set("sub_1", sub("sub_1"));
  await e.handle(webhook(e, completed("evt_1", "sub_1")));
  e.store.rows[0].org = ORG;
  let res = await e.handle(new Request(`${BASE}/v1/orgs/${ORG}/standing`));
  assertEquals(res.status, 200);
  assertEquals(res.headers.get("cache-control"), "no-store");
  assertEquals(await res.json(), { status: "active", grace_until: null, period_end: "2027-12-04T00:00:00.000Z" });
  e.stripe.subs.set("sub_1", sub("sub_1", { status: "canceled", endedAt: new Date("2026-12-10T00:00:00Z") }));
  await e.handle(webhook(e, { id: "evt_2", type: "customer.subscription.deleted", object: { id: "sub_1" } }));
  res = await e.handle(new Request(`http://localhost/v1/orgs/${ORG}/standing`));
  assertEquals(await res.json(), {
    status: "canceled",
    grace_until: "2026-12-24T00:00:00.000Z",
    period_end: "2027-12-04T00:00:00.000Z",
  });
});

Deno.test("standing_404", async () => {
  const e = await env();
  const res = await e.handle(new Request(`${BASE}/v1/orgs/${ORG}/standing`));
  assertEquals(res.status, 404);
});

Deno.test("standing_bad_id_404", async () => {
  const e = await env();
  for (const id of [ORG.toUpperCase(), ORG.slice(2), ORG + "00", "zz" + ORG.slice(2)]) {
    const res = await e.handle(new Request(`${BASE}/v1/orgs/${id}/standing`));
    assertEquals(res.status, 404, id);
  }
});

// --------------------------------------------------------------- routing

Deno.test("unknown_route_404_wrong_method_405", async () => {
  const e = await env();
  assertEquals((await e.handle(new Request(BASE + "/v1/nothing"))).status, 404);
  assertEquals((await e.handle(new Request("http://localhost/other/v1/checkout"))).status, 404);
  assertEquals((await e.handle(new Request(BASE + "/v1/checkout"))).status, 405);
  assertEquals((await e.handle(new Request(`${BASE}/v1/checkout/${SESSION}`, { method: "DELETE" }))).status, 405);
  assertEquals((await e.handle(new Request(BASE + "/v1/stripe/webhook"))).status, 405);
  assertEquals((await e.handle(new Request(`${BASE}/v1/orgs/${ORG}/standing`, { method: "POST" }))).status, 405);
});

// ------------------------------------------------------------------ logs

Deno.test("logs_never_contain_invite", async () => {
  const e = await env();
  e.stripe.subs.set("sub_1", sub("sub_1"));
  await e.handle(form({ seats: "3", email: "buyer@example.com" }));
  await e.handle(webhook(e, completed("evt_1", "sub_1")));
  await e.handle(new Request(`${BASE}/v1/checkout/${SESSION}`));
  // Failure paths log too.
  e.store.failRecord = true;
  const ev2 = completed("evt_2", "sub_1");
  (ev2.object as Record<string, unknown>).id = "cs_test_second000000";
  await e.handle(webhook(e, ev2));
  e.store.jobs = [{ subscription: "sub_1", seatsBilled: 5, seatsNow: 6 }];
  e.stripe.failQuantity.add("si_sub_1");
  await cron(e, "Bearer " + CRON);
  assert(e.minted.length >= 2);
  assert(e.logs.length > 0);
  for (const line of e.logs) {
    for (const code of e.minted) assert(!line.includes(code) && !line.includes(code.slice(4)), line);
    assert(!line.includes("buyer@example.com"), line);
  }
});
