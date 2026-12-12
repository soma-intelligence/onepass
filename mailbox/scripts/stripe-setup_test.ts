import { assertEquals, assertRejects, assertStringIncludes } from "jsr:@std/assert@1.0.19";
import { LOOKUP_KEY, parseArgs, priceParams, refuseLiveKey, run } from "./stripe-setup.ts";

Deno.test("price parameters match the contract", () => {
  const p = priceParams("prod_x");
  assertEquals(p.unit_amount, 7200);
  assertEquals(p.currency, "usd");
  assertEquals(p.recurring.interval, "year");
  assertEquals(p.lookup_key, LOOKUP_KEY);
  assertEquals(LOOKUP_KEY, "cleon_business_annual");
});

Deno.test("live keys are refused without --live", () => {
  assertEquals(refuseLiveKey("sk_live_abc", false) !== null, true);
  assertEquals(refuseLiveKey("rk_live_abc", false) !== null, true);
  assertEquals(refuseLiveKey("sk_live_abc", true), null);
  assertEquals(refuseLiveKey("sk_test_abc", false), null);
});

Deno.test("run refuses a live key before any network call", async () => {
  await assertRejects(
    () => run([], (k) => k === "STRIPE_SECRET_KEY" ? "sk_live_abc" : undefined, () => {}),
    Error,
    "--live",
  );
});

Deno.test("dry run prints parameters, needs no key", async () => {
  const lines: string[] = [];
  await run(["--dry-run", "--webhook-url", "https://x.example/org-billing/v1/stripe/webhook"], () => undefined, (s) =>
    lines.push(s));
  const out = lines.join("\n");
  assertStringIncludes(out, '"unit_amount":7200');
  assertStringIncludes(out, "customer.subscription.deleted");
  assertStringIncludes(out, "cleon_business_annual");
});

Deno.test("webhook url must be https", () => {
  assertEquals(parseArgs(["--dry-run"]).dryRun, true);
  try {
    parseArgs(["--webhook-url", "http://x"]);
    throw new Error("no throw");
  } catch (e) {
    assertStringIncludes((e as Error).message, "https");
  }
});
