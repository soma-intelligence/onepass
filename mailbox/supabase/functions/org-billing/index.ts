// org-billing entry point: secrets and wiring (spec 5.2). verify_jwt = false
// in config.toml: the checkout form, Stripe and the app call it without a
// Supabase JWT; routes.ts checks the Stripe signature and the cron key.
//
// Secrets: STRIPE_SECRET_KEY (sk_test_; an sk_live_ or rk_live_ key only with
// ORG_BILLING_LIVE=true), STRIPE_WEBHOOK_SECRET, ORG_BILLING_DB_URL (as
// onepass_mailbox_billing), ORG_BILLING_SEAL_KEY (base64, at least 32 bytes),
// MAILBOX_CRON_KEY (at least 32 characters), ORG_BILLING_SUCCESS_URL,
// ORG_BILLING_CANCEL_URL, MAILBOX_PUBLIC_URL (the server address shown to the
// buyer). STRIPE_PRICE_BUSINESS is the Price lookup key, cleon_business_annual
// when unset. Without one of the required secrets the function refuses to
// start: a self-hoster does not deploy it.
import { cronKeyFromEnv } from "../_shared/cron.ts";
import { handler } from "./routes.ts";
import { sealKey } from "./seal.ts";
import { billingStore } from "./store.ts";
import { liveKeyRefused, stripeGateway } from "./stripe.ts";

function required(name: string): string {
  const v = Deno.env.get(name);
  if (!v) throw new Error(`org-billing: missing secret ${name}`);
  return v;
}

const secretKey = required("STRIPE_SECRET_KEY");
if (liveKeyRefused(secretKey, Deno.env.get("ORG_BILLING_LIVE"))) {
  throw new Error("org-billing: a live Stripe key needs ORG_BILLING_LIVE=true");
}

const handle = handler({
  store: billingStore(required("ORG_BILLING_DB_URL")),
  stripe: stripeGateway(
    secretKey,
    required("STRIPE_WEBHOOK_SECRET"),
    Deno.env.get("STRIPE_PRICE_BUSINESS") || "cleon_business_annual",
  ),
  sealKey: await sealKey(required("ORG_BILLING_SEAL_KEY")),
  cronKey: cronKeyFromEnv(Deno.env.get("MAILBOX_CRON_KEY")),
  successUrl: required("ORG_BILLING_SUCCESS_URL"),
  cancelUrl: required("ORG_BILLING_CANCEL_URL"),
  serverUrl: required("MAILBOX_PUBLIC_URL"),
  mintToken: () => crypto.getRandomValues(new Uint8Array(32)),
  log: (m) => console.log(m),
});

Deno.serve((req) => handle(req));
