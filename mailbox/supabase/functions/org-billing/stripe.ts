import Stripe from "stripe";

export interface SubscriptionState {
  id: string;
  customer: string;
  status: "active" | "past_due" | "canceled";
  seats: number;
  periodEnd: Date;
  endedAt: Date | null;
  itemId: string;
}

export interface StripeGateway {
  /** Creates a subscription Checkout session and returns its URL. */
  createCheckout(p: { seats: number; email: string; successUrl: string; cancelUrl: string }): Promise<string>;
  /** Throws UntrackedStatusError when Stripe reports a status we do not track (incomplete, paused). */
  subscription(id: string): Promise<SubscriptionState>;
  setQuantity(itemId: string, seats: number, raise: boolean): Promise<void>;
  verify(
    body: string,
    signature: string | null,
  ): Promise<{ id: string; type: string; object: Record<string, unknown> }>;
}

/** Stripe status to ours. null means ignore the event. */
export function mapStatus(stripe: string): "active" | "past_due" | "canceled" | null {
  switch (stripe) {
    case "active":
    case "trialing":
      return "active";
    case "past_due":
    case "unpaid":
      return "past_due";
    case "canceled":
    case "incomplete_expired":
      return "canceled";
    default:
      return null;
  }
}

/** The subscription is in a Stripe status we deliberately do not track (incomplete, paused). Not a transport failure. */
export class UntrackedStatusError extends Error {
  readonly status: string;
  constructor(status: string) {
    super("subscription status not tracked: " + status);
    this.name = "UntrackedStatusError";
    this.status = status;
  }
}

export interface GatewayOptions {
  /** Test seam: replaces the fetch based client so no request leaves the process. */
  httpClient?: ReturnType<typeof Stripe.createFetchHttpClient>;
}

export function stripeGateway(
  secretKey: string,
  webhookSecret: string,
  priceLookupKey: string,
  opts: GatewayOptions = {},
): StripeGateway {
  const stripe = new Stripe(secretKey, {
    httpClient: opts.httpClient ?? Stripe.createFetchHttpClient(),
    timeout: 10_000,
    maxNetworkRetries: 1,
  });
  const cryptoProvider = Stripe.createSubtleCryptoProvider();
  let priceId: string | undefined;

  async function price(): Promise<string> {
    if (priceId) return priceId;
    const list = await stripe.prices.list({ lookup_keys: [priceLookupKey], active: true, limit: 1 });
    const found = list.data[0];
    if (!found) throw new Error("stripe price not found for lookup key");
    priceId = found.id;
    return priceId;
  }

  return {
    async createCheckout(p) {
      const session = await stripe.checkout.sessions.create({
        mode: "subscription",
        line_items: [{
          price: await price(),
          quantity: p.seats,
          adjustable_quantity: { enabled: true, minimum: 1, maximum: 1000 },
        }],
        customer_email: p.email,
        allowed_payment_method_types: ["card"],
        success_url: p.successUrl + "?session_id={CHECKOUT_SESSION_ID}",
        cancel_url: p.cancelUrl,
        subscription_data: { metadata: { product: "cleon_business" } },
      });
      if (!session.url) throw new Error("stripe checkout session has no url");
      return session.url;
    },

    async subscription(id) {
      const sub = await stripe.subscriptions.retrieve(id);
      const status = mapStatus(sub.status);
      if (!status) throw new UntrackedStatusError(sub.status);
      const item = sub.items.data[0];
      if (!item) throw new Error("subscription has no item");
      // Recent API versions carry the period on the item; older ones on the subscription.
      const end = item.current_period_end ??
        (sub as unknown as { current_period_end?: number }).current_period_end;
      if (typeof end !== "number") throw new Error("subscription has no period end");
      const customer = typeof sub.customer === "string" ? sub.customer : sub.customer.id;
      return {
        id: sub.id,
        customer,
        status,
        seats: item.quantity ?? 1,
        periodEnd: new Date(end * 1000),
        endedAt: sub.ended_at ? new Date(sub.ended_at * 1000) : null,
        itemId: item.id,
      };
    },

    async setQuantity(itemId, seats, raise) {
      await stripe.subscriptionItems.update(itemId, {
        quantity: seats,
        proration_behavior: raise ? "always_invoice" : "none",
      });
    },

    async verify(body, signature) {
      if (!signature) throw new Error("missing stripe signature");
      const ev = await stripe.webhooks.constructEventAsync(body, signature, webhookSecret, undefined, cryptoProvider);
      return { id: ev.id, type: ev.type, object: ev.data.object as unknown as Record<string, unknown> };
    },
  };
}
