// The database side of org-billing: onepass_mailbox_billing over
// ORG_BILLING_DB_URL, one SQL function call per method (migrations
// 20261204120000_mailbox_org_billing and 20261204130000_..._event_known).
// Through the pooler in transaction mode: no prepared statements.
import postgres from "postgres";

export interface CheckoutRecord {
  session: string;
  customer: string;
  subscription: string;
  status: "active" | "past_due" | "canceled";
  seats: number;
  periodEnd: Date;
  /** SHA-256 of the invite code's UTF-8 bytes. */
  inviteHash: Uint8Array;
  /** The invite code sealed by seal.ts. */
  inviteSealed: Uint8Array;
}

export interface SubscriptionUpdate {
  subscription: string;
  status: "active" | "past_due" | "canceled";
  seats: number;
  periodEnd: Date;
  endedAt: Date | null;
}

export type ClaimState = "pending" | "ready" | "created" | "expired";

export interface BillingStore {
  /** billing_record_checkout: idempotent per checkout session. */
  recordCheckout(r: CheckoutRecord): Promise<void>;
  /** billing_apply_subscription: false when no row has this subscription (yet). */
  applySubscription(u: SubscriptionUpdate): Promise<boolean>;
  /** billing_event_known: true when the event was already processed. Writes nothing. */
  eventKnown(id: string): Promise<boolean>;
  /** billing_event_seen: marks the event processed; true when it already was. */
  eventSeen(id: string): Promise<boolean>;
  /** billing_claim. */
  claim(session: string): Promise<{ state: ClaimState; sealed: Uint8Array | null }>;
  /** billing_standing: null when the organisation has no billing. */
  standing(org: Uint8Array): Promise<{ status: string; graceUntil: Date | null; periodEnd: Date | null } | null>;
  /** billing_seat_jobs. */
  seatJobs(): Promise<{ subscription: string; seatsBilled: number; seatsNow: number }[]>;
  /** billing_set_seats. */
  setSeats(subscription: string, seats: number): Promise<void>;
}

type Row = Record<string, unknown>;

function bytes(v: unknown): Uint8Array | null {
  return v instanceof Uint8Array ? new Uint8Array(v) : null;
}

function date(v: unknown): Date | null {
  return v instanceof Date ? v : v == null ? null : new Date(String(v));
}

export function billingStore(url: string): BillingStore {
  const sql = postgres(url, {
    prepare: false,
    max: 2,
    idle_timeout: 20,
    connect_timeout: 10,
    onnotice: () => {},
    connection: { application_name: "onepass-org-billing" },
  });

  async function call(fn: string, params: { value: unknown; cast: string }[]): Promise<Row[]> {
    const text = `select * from onepass_mailbox.${fn}(${params.map((p, i) => `$${i + 1}::${p.cast}`).join(", ")})`;
    const rows = await sql.unsafe(text, params.map((p) => p.value) as never[]);
    return Array.from(rows, (r) => r as Row);
  }

  return {
    async recordCheckout(r) {
      await call("billing_record_checkout", [
        { value: r.session, cast: "text" },
        { value: r.customer, cast: "text" },
        { value: r.subscription, cast: "text" },
        { value: r.status, cast: "text" },
        { value: r.seats, cast: "integer" },
        { value: r.periodEnd, cast: "timestamptz" },
        { value: r.inviteHash, cast: "bytea" },
        { value: r.inviteSealed, cast: "bytea" },
      ]);
    },
    async applySubscription(u) {
      const rows = await call("billing_apply_subscription", [
        { value: u.subscription, cast: "text" },
        { value: u.status, cast: "text" },
        { value: u.seats, cast: "integer" },
        { value: u.periodEnd, cast: "timestamptz" },
        { value: u.endedAt, cast: "timestamptz" },
      ]);
      return rows[0]?.billing_apply_subscription === true;
    },
    async eventKnown(id) {
      const rows = await call("billing_event_known", [{ value: id, cast: "text" }]);
      return rows[0]?.billing_event_known === true;
    },
    async eventSeen(id) {
      const rows = await call("billing_event_seen", [{ value: id, cast: "text" }]);
      return rows[0]?.billing_event_seen === true;
    },
    async claim(session) {
      const rows = await call("billing_claim", [{ value: session, cast: "text" }]);
      const state = String(rows[0]?.state);
      if (state !== "pending" && state !== "ready" && state !== "created" && state !== "expired") {
        throw new Error("billing_claim returned an unknown state");
      }
      return { state, sealed: bytes(rows[0]?.invite_sealed) };
    },
    async standing(org) {
      const rows = await call("billing_standing", [{ value: org, cast: "bytea" }]);
      const r = rows[0];
      if (!r) return null;
      return { status: String(r.status), graceUntil: date(r.grace_until), periodEnd: date(r.period_end) };
    },
    async seatJobs() {
      const rows = await call("billing_seat_jobs", []);
      return rows.map((r) => ({
        subscription: String(r.subscription),
        seatsBilled: Number(r.seats_billed),
        seatsNow: Number(r.seats_now),
      }));
    },
    async setSeats(subscription, seats) {
      await call("billing_set_seats", [{ value: subscription, cast: "text" }, { value: seats, cast: "integer" }]);
    },
  };
}
