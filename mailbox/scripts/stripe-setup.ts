// Creates (or finds) the Stripe objects behind Cléon Business (OP-34).
//
//   STRIPE_SECRET_KEY=sk_test_... deno run --allow-env --allow-net \
//     mailbox/scripts/stripe-setup.ts [--webhook-url <url>] [--live] [--dry-run]
//
// Product "Cléon Business" and one Price: 7200 cents USD a year per unit,
// lookup_key cleon_business_annual (the org-billing default). Both are found
// by lookup key or metadata first, so a second run creates nothing. With
// --webhook-url the endpoint for the four subscription events is created
// (the url is the one of POST /org-billing/v1/stripe/webhook) and its signing
// secret is printed once: store it as STRIPE_WEBHOOK_SECRET.
// A live key (sk_live_, rk_live_) is refused without --live.
// --dry-run prints the parameters and needs neither a key nor the network.
import Stripe from "npm:stripe@23.0.0";

export const LOOKUP_KEY = "cleon_business_annual";
export const PRODUCT_KEY = "cleon_business";
export const WEBHOOK_EVENTS = [
  "checkout.session.completed",
  "customer.subscription.created",
  "customer.subscription.updated",
  "customer.subscription.deleted",
] as const;

export function productParams() {
  return { name: "Cléon Business", metadata: { product: PRODUCT_KEY } };
}

export function priceParams(productId: string) {
  return {
    product: productId,
    currency: "usd",
    unit_amount: 7200,
    recurring: { interval: "year" as const },
    lookup_key: LOOKUP_KEY,
  };
}

export function webhookParams(url: string) {
  return { url, enabled_events: [...WEBHOOK_EVENTS], description: "Cléon Business billing" };
}

export function refuseLiveKey(key: string, live: boolean): string | null {
  if ((key.startsWith("sk_live_") || key.startsWith("rk_live_")) && !live) {
    return "refusing a live Stripe key without --live";
  }
  return null;
}

export function parseArgs(args: string[]) {
  const out = { live: false, dryRun: false, webhookUrl: undefined as string | undefined };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--live") out.live = true;
    else if (a === "--dry-run") out.dryRun = true;
    else if (a === "--webhook-url") out.webhookUrl = args[++i];
    else if (a.startsWith("--webhook-url=")) out.webhookUrl = a.slice("--webhook-url=".length);
    else throw new Error(`unknown argument ${a}`);
  }
  if (out.webhookUrl !== undefined && !/^https:\/\/\S+$/.test(out.webhookUrl)) {
    throw new Error("--webhook-url must be an https URL");
  }
  return out;
}

export async function run(args: string[], env: (k: string) => string | undefined, log: (s: string) => void) {
  const opts = parseArgs(args);
  if (opts.dryRun) {
    log("dry run, no network call");
    log("product " + JSON.stringify(productParams()));
    log("price " + JSON.stringify(priceParams("<product id>")));
    if (opts.webhookUrl) log("webhook " + JSON.stringify(webhookParams(opts.webhookUrl)));
    return;
  }
  const key = env("STRIPE_SECRET_KEY");
  if (!key) throw new Error("STRIPE_SECRET_KEY is not set");
  const refusal = refuseLiveKey(key, opts.live);
  if (refusal) throw new Error(refusal);

  const stripe = new Stripe(key, { httpClient: Stripe.createFetchHttpClient() });
  const found = await stripe.prices.list({ lookup_keys: [LOOKUP_KEY], active: true, limit: 1 });
  if (found.data[0]) {
    log(`price ${found.data[0].id} exists (lookup key ${LOOKUP_KEY})`);
  } else {
    const products = await stripe.products.search({
      query: `metadata['product']:'${PRODUCT_KEY}' AND active:'true'`,
      limit: 1,
    });
    const product = products.data[0] ?? await stripe.products.create(productParams());
    log(`product ${product.id}`);
    const price = await stripe.prices.create(priceParams(product.id));
    log(`price ${price.id} created`);
  }

  if (opts.webhookUrl) {
    const existing = await stripe.webhookEndpoints.list({ limit: 100 });
    if (existing.data.some((e) => e.url === opts.webhookUrl)) {
      log("webhook endpoint exists for this url, its secret is shown at creation only");
    } else {
      const endpoint = await stripe.webhookEndpoints.create(webhookParams(opts.webhookUrl));
      log(`webhook ${endpoint.id} created`);
      log(`STRIPE_WEBHOOK_SECRET=${endpoint.secret} (shown once)`);
    }
  }
}

if (import.meta.main) {
  try {
    await run(Deno.args, (k) => Deno.env.get(k), (s) => console.log(s));
  } catch (e) {
    console.error(e instanceof Error ? e.message : "failed");
    Deno.exit(1);
  }
}
