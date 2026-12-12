import { assert, assertEquals, assertRejects } from "@std/assert";
import Stripe from "stripe";
import { liveKeyRefused, mapStatus, stripeGateway, UntrackedStatusError } from "./stripe.ts";

const WHSEC = "whsec_test_secret";

type Captured = { method: string; url: URL; body: string };

function fakeFetch(captured: Captured[], routes: (c: Captured) => unknown): typeof fetch {
  return async (input, init) => {
    const req = new Request(input, init);
    const c = { method: req.method, url: new URL(req.url), body: await req.text() };
    captured.push(c);
    return new Response(JSON.stringify(routes(c)), { status: 200, headers: { "content-type": "application/json" } });
  };
}

function gateway(captured: Captured[], routes: (c: Captured) => unknown) {
  return stripeGateway("sk_test_x", WHSEC, "cleon_business_annual", {
    httpClient: Stripe.createFetchHttpClient(fakeFetch(captured, routes)),
  });
}

Deno.test("map_status_table", () => {
  const table: Record<string, string | null> = {
    active: "active",
    trialing: "active",
    past_due: "past_due",
    unpaid: "past_due",
    canceled: "canceled",
    incomplete_expired: "canceled",
    incomplete: null,
    paused: null,
  };
  for (const [stripe, ours] of Object.entries(table)) assertEquals(mapStatus(stripe), ours, stripe);
  assertEquals(mapStatus("something_new"), null);
});

Deno.test("verify_rejects_bad_signature", async () => {
  const gw = gateway([], () => ({}));
  const body = JSON.stringify({ id: "evt_1", object: "event", type: "x", data: { object: {} } });
  await assertRejects(() => gw.verify(body, null));
  await assertRejects(() => gw.verify(body, "t=1,v1=deadbeef"));
  const stripe = new Stripe("sk_test_x");
  const signed = await stripe.webhooks.generateTestHeaderStringAsync({
    payload: body,
    secret: "whsec_other",
    cryptoProvider: Stripe.createSubtleCryptoProvider(),
  });
  await assertRejects(() => gw.verify(body, signed));
});

Deno.test("verify_rejects_tampered_body", async () => {
  const gw = gateway([], () => ({}));
  const body = JSON.stringify({ id: "evt_1", object: "event", type: "x", data: { object: { n: 1 } } });
  const stripe = new Stripe("sk_test_x");
  const sig = await stripe.webhooks.generateTestHeaderStringAsync({
    payload: body,
    secret: WHSEC,
    cryptoProvider: Stripe.createSubtleCryptoProvider(),
  });
  await gw.verify(body, sig);
  await assertRejects(() => gw.verify(body.replace('"n":1', '"n":2'), sig));
});

Deno.test("verify_accepts_signed", async () => {
  const gw = gateway([], () => ({}));
  const body = JSON.stringify({
    id: "evt_1",
    object: "event",
    type: "customer.subscription.updated",
    data: { object: { id: "sub_1", status: "active" } },
  });
  const stripe = new Stripe("sk_test_x");
  const sig = await stripe.webhooks.generateTestHeaderStringAsync({
    payload: body,
    secret: WHSEC,
    cryptoProvider: Stripe.createSubtleCryptoProvider(),
  });
  const ev = await gw.verify(body, sig);
  assertEquals(ev.id, "evt_1");
  assertEquals(ev.type, "customer.subscription.updated");
  assertEquals(ev.object.id, "sub_1");
});

Deno.test("checkout_params", async () => {
  const captured: Captured[] = [];
  const gw = gateway(captured, (c) => {
    if (c.url.pathname === "/v1/prices") return { object: "list", data: [{ id: "price_1" }], has_more: false };
    return { id: "cs_1", url: "https://checkout.stripe.com/c/pay/cs_1" };
  });
  const url = await gw.createCheckout({
    seats: 5,
    email: "boss@example.com",
    successUrl: "https://x.test/ok",
    cancelUrl: "https://x.test/no",
  });
  assertEquals(url, "https://checkout.stripe.com/c/pay/cs_1");
  const price = captured.find((c) => c.url.pathname === "/v1/prices")!;
  assertEquals(price.url.searchParams.get("lookup_keys[0]"), "cleon_business_annual");
  const post = captured.find((c) => c.url.pathname === "/v1/checkout/sessions")!;
  const p = new URLSearchParams(post.body);
  assertEquals(p.get("mode"), "subscription");
  assertEquals(p.get("line_items[0][price]"), "price_1");
  assertEquals(p.get("line_items[0][quantity]"), "5");
  assertEquals(p.get("line_items[0][adjustable_quantity][enabled]"), "true");
  assertEquals(p.get("line_items[0][adjustable_quantity][minimum]"), "1");
  assertEquals(p.get("line_items[0][adjustable_quantity][maximum]"), "1000");
  assertEquals(p.get("customer_email"), "boss@example.com");
  assertEquals(p.get("allowed_payment_method_types[0]"), "card");
  assertEquals(p.get("success_url"), "https://x.test/ok?session_id={CHECKOUT_SESSION_ID}");
  assertEquals(p.get("cancel_url"), "https://x.test/no");
  assertEquals(p.get("subscription_data[metadata][product]"), "cleon_business");

  // the price is cached: a second checkout does not look it up again
  await gw.createCheckout({
    seats: 1,
    email: "a@b.test",
    successUrl: "https://x.test/ok",
    cancelUrl: "https://x.test/no",
  });
  assertEquals(captured.filter((c) => c.url.pathname === "/v1/prices").length, 1);
});

Deno.test("checkout_unknown_price_fails", async () => {
  const gw = gateway([], () => ({ object: "list", data: [], has_more: false }));
  await assertRejects(() =>
    gw.createCheckout({ seats: 1, email: "a@b.test", successUrl: "https://x/ok", cancelUrl: "https://x/no" })
  );
});

Deno.test("subscription_reads_item_period_end", async () => {
  const gw = gateway([], () => ({
    id: "sub_1",
    object: "subscription",
    customer: "cus_1",
    status: "trialing",
    ended_at: null,
    items: { object: "list", data: [{ id: "si_1", quantity: 7, current_period_end: 1800000000 }] },
  }));
  const s = await gw.subscription("sub_1");
  assertEquals(s.id, "sub_1");
  assertEquals(s.customer, "cus_1");
  assertEquals(s.status, "active");
  assertEquals(s.seats, 7);
  assertEquals(s.itemId, "si_1");
  assertEquals(s.periodEnd.getTime(), 1800000000 * 1000);
  assertEquals(s.endedAt, null);
});

Deno.test("subscription_canceled_with_end_and_expanded_customer", async () => {
  const gw = gateway([], () => ({
    id: "sub_2",
    object: "subscription",
    customer: { id: "cus_2" },
    status: "canceled",
    ended_at: 1790000000,
    items: { object: "list", data: [{ id: "si_2", quantity: 2, current_period_end: 1795000000 }] },
  }));
  const s = await gw.subscription("sub_2");
  assertEquals(s.customer, "cus_2");
  assertEquals(s.status, "canceled");
  assertEquals(s.endedAt?.getTime(), 1790000000 * 1000);
});

Deno.test("subscription_untracked_status_typed_error", async () => {
  const gw = gateway([], () => ({
    id: "sub_3",
    object: "subscription",
    customer: "cus_3",
    status: "paused",
    items: { object: "list", data: [{ id: "si_3", quantity: 1, current_period_end: 1800000000 }] },
  }));
  const err = await assertRejects(() => gw.subscription("sub_3"), UntrackedStatusError);
  assertEquals(err.status, "paused");
});

Deno.test("set_quantity_proration", async () => {
  const captured: Captured[] = [];
  const gw = gateway(captured, () => ({ id: "si_1", object: "subscription_item" }));
  await gw.setQuantity("si_1", 9, true);
  await gw.setQuantity("si_1", 3, false);
  const [up, down] = captured.map((c) => new URLSearchParams(c.body));
  assert(captured.every((c) => c.url.pathname === "/v1/subscription_items/si_1"));
  assertEquals(up.get("quantity"), "9");
  assertEquals(up.get("proration_behavior"), "always_invoice");
  assertEquals(down.get("quantity"), "3");
  assertEquals(down.get("proration_behavior"), "none");
});

Deno.test("subscription_business_by_price_or_metadata", async () => {
  const base = {
    object: "subscription",
    customer: "cus_1",
    status: "active",
    ended_at: null,
  };
  const item = (lookup: string | null) => ({
    object: "list",
    data: [{ id: "si_1", quantity: 2, current_period_end: 1800000000, price: { id: "price_x", lookup_key: lookup } }],
  });
  const cases: [Record<string, unknown>, boolean][] = [
    [{ ...base, id: "sub_a", items: item("cleon_business_annual"), metadata: {} }, true],
    [{ ...base, id: "sub_b", items: item(null), metadata: { product: "cleon_business" } }, true],
    [{ ...base, id: "sub_c", items: item("karla_monthly"), metadata: { product: "karla" } }, false],
    [{ ...base, id: "sub_d", items: item(null), metadata: {} }, false],
  ];
  for (const [body, want] of cases) {
    const gw = gateway([], () => body);
    assertEquals((await gw.subscription(body.id as string)).business, want, body.id as string);
  }
});

Deno.test("subscription_quantity_clamped_to_1", async () => {
  for (const quantity of [0, null]) {
    const gw = gateway([], () => ({
      id: "sub_0",
      object: "subscription",
      customer: "cus_0",
      status: "active",
      ended_at: null,
      items: { object: "list", data: [{ id: "si_0", quantity, current_period_end: 1800000000 }] },
    }));
    assertEquals((await gw.subscription("sub_0")).seats, 1, String(quantity));
  }
});

Deno.test("live_key_guard", () => {
  assert(liveKeyRefused("sk_live_abc", undefined));
  assert(liveKeyRefused("rk_live_abc", undefined));
  assert(liveKeyRefused("rk_live_abc", "TRUE"));
  assert(liveKeyRefused("sk_live_abc", "1"));
  assert(!liveKeyRefused("sk_live_abc", "true"));
  assert(!liveKeyRefused("rk_live_abc", "true"));
  assert(!liveKeyRefused("sk_test_abc", undefined));
  assert(!liveKeyRefused("rk_test_abc", undefined));
});
