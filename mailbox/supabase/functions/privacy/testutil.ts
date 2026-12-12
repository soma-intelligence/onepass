// Test helpers of the privacy function: an in-memory Store that keeps the rules the
// migration enforces with triggers (five addresses per key, no send after a revoke, a revoke
// cancels what is queued), fakes for HIBP and the mailer, and signed requests. Not imported
// by the function.
import { signedHeaders, type SignOpts, type TestKey } from "../mailbox/testutil.ts";
import { b64url, equal, hex } from "./crypto.ts";
import type { Breach, Hibp, HibpResult } from "./hibp.ts";
import type { Mail, Mailer } from "./mailer.ts";
import {
  CapReached,
  type CodeRow,
  type DueRow,
  type EmailRow,
  MandateClosed,
  type MandateInput,
  type MandateRow,
  type RequestInput,
  type RequestRow,
  type Store,
} from "./store.ts";

interface MandateRec extends MandateRow {
  emailHmac: Uint8Array;
  sealedProfile: Uint8Array | null;
}

export class MemoryStore implements Store {
  nonces = new Set<string>();
  clients = new Map<string, Uint8Array>();
  counters = new Map<string, number>();
  emails = new Map<string, EmailRow>();
  codes = new Map<string, CodeRow>();
  mandates = new Map<string, MandateRec>();
  requests = new Map<string, RequestRow>();
  events: { requestId: string; kind: string }[] = [];
  cleanups = 0;

  private key(keyId: Uint8Array, h: Uint8Array): string {
    return hex(keyId) + ":" + hex(h);
  }

  nonce(keyId: Uint8Array, nonce: Uint8Array): Promise<boolean> {
    const k = hex(keyId) + ":" + hex(nonce);
    if (this.nonces.has(k)) return Promise.resolve(false);
    this.nonces.add(k);
    return Promise.resolve(true);
  }

  client(keyId: Uint8Array, publicKey: Uint8Array): Promise<void> {
    if (!this.clients.has(hex(keyId))) this.clients.set(hex(keyId), publicKey);
    return Promise.resolve();
  }

  take(bucket: string, window: Date, max: number): Promise<boolean> {
    const k = bucket + "@" + window.toISOString();
    const n = this.counters.get(k) ?? 0;
    if (n >= max) return Promise.resolve(false);
    this.counters.set(k, n + 1);
    return Promise.resolve(true);
  }

  email(keyId: Uint8Array, h: Uint8Array): Promise<EmailRow | null> {
    return Promise.resolve(this.emails.get(this.key(keyId, h)) ?? null);
  }

  private countOthers(keyId: Uint8Array, h: Uint8Array): number {
    const prefix = hex(keyId) + ":";
    let n = 0;
    for (const k of this.emails.keys()) if (k.startsWith(prefix) && k !== this.key(keyId, h)) n++;
    return n;
  }

  saveCode(keyId: Uint8Array, h: Uint8Array, codeHash: Uint8Array, expiresAt: Date): Promise<void> {
    if (this.countOthers(keyId, h) >= 5) return Promise.reject(new CapReached());
    this.codes.set(this.key(keyId, h), { codeHash, expiresAt, attempts: 0 });
    return Promise.resolve();
  }

  code(keyId: Uint8Array, h: Uint8Array): Promise<CodeRow | null> {
    return Promise.resolve(this.codes.get(this.key(keyId, h)) ?? null);
  }

  failCode(keyId: Uint8Array, h: Uint8Array): Promise<void> {
    const c = this.codes.get(this.key(keyId, h));
    if (c) c.attempts++;
    return Promise.resolve();
  }

  verify(keyId: Uint8Array, h: Uint8Array, sealed: Uint8Array, now: Date): Promise<void> {
    const k = this.key(keyId, h);
    if (!this.emails.has(k) && this.countOthers(keyId, h) >= 5) return Promise.reject(new CapReached());
    const prev = this.emails.get(k);
    this.emails.set(k, {
      emailSealed: sealed,
      verifiedAt: now,
      checkedAt: prev?.checkedAt ?? null,
      breachNames: prev?.breachNames ?? [],
      resultSealed: prev?.resultSealed ?? null,
    });
    this.codes.delete(k);
    return Promise.resolve();
  }

  checked(keyId: Uint8Array, h: Uint8Array, names: string[], resultSealed: Uint8Array, now: Date): Promise<void> {
    const row = this.emails.get(this.key(keyId, h));
    if (row) {
      row.checkedAt = now;
      row.breachNames = names;
      row.resultSealed = resultSealed;
    }
    return Promise.resolve();
  }

  removeEmail(keyId: Uint8Array, h: Uint8Array): Promise<boolean> {
    const k = this.key(keyId, h);
    this.codes.delete(k);
    return Promise.resolve(this.emails.delete(k));
  }

  createMandate(m: MandateInput, requests: RequestInput[], now: Date): Promise<string> {
    const id = crypto.randomUUID();
    this.mandates.set(id, {
      id,
      keyId: m.keyId,
      startsAt: m.startsAt,
      endsAt: m.endsAt,
      revokedAt: null,
      signature: m.signature,
      emailHmac: m.emailHmac,
      sealedProfile: m.sealedProfile,
    });
    for (const r of requests) {
      const rid = crypto.randomUUID();
      this.requests.set(rid, {
        id: rid,
        mandateId: id,
        brokerId: r.brokerId,
        brokerName: r.brokerName,
        brokerEmail: r.brokerEmail,
        law: r.law,
        language: r.language,
        status: r.brokerEmail ? "queued" : "needs_action",
        sentAt: null,
        nextAt: r.brokerEmail ? now : null,
        followUps: 0,
        updatedAt: now,
      });
      this.events.push({ requestId: rid, kind: "queued" });
    }
    return Promise.resolve(id);
  }

  private row(m: MandateRec): MandateRow {
    return {
      id: m.id,
      keyId: m.keyId,
      startsAt: m.startsAt,
      endsAt: m.endsAt,
      revokedAt: m.revokedAt,
      signature: m.signature,
    };
  }

  mandate(id: string): Promise<{ mandate: MandateRow; requests: RequestRow[] } | null> {
    const m = this.mandates.get(id);
    if (!m) return Promise.resolve(null);
    const rs = [...this.requests.values()].filter((r) => r.mandateId === id)
      .sort((a, b) => a.brokerName.localeCompare(b.brokerName));
    return Promise.resolve({ mandate: this.row(m), requests: rs.map((r) => ({ ...r })) });
  }

  revoke(id: string, now: Date): Promise<boolean> {
    const m = this.mandates.get(id);
    if (!m || m.revokedAt) return Promise.resolve(false);
    m.revokedAt = now;
    for (const r of this.requests.values()) {
      if (r.mandateId === id && ["queued", "sent", "follow_up_sent", "needs_action"].includes(r.status)) {
        r.status = "cancelled";
        r.nextAt = null;
      }
    }
    return Promise.resolve(true);
  }

  due(now: Date, limit: number): Promise<DueRow[]> {
    const today = now.toISOString().slice(0, 10);
    const out: DueRow[] = [];
    const rows = [...this.requests.values()].sort((a, b) => (a.nextAt?.getTime() ?? 0) - (b.nextAt?.getTime() ?? 0));
    for (const r of rows) {
      const m = this.mandates.get(r.mandateId)!;
      if (
        ["queued", "sent", "follow_up_sent"].includes(r.status) && r.nextAt && r.nextAt <= now &&
        !m.revokedAt && m.endsAt >= today && m.sealedProfile
      ) {
        out.push({ ...r, sealedProfile: m.sealedProfile, mandate: this.row(m) });
      }
      if (out.length >= limit) break;
    }
    return Promise.resolve(out);
  }

  markSent(
    id: string,
    status: "sent" | "follow_up_sent",
    sentAt: Date | null,
    nextAt: Date | null,
    followUps: number,
    now: Date,
  ): Promise<void> {
    const r = this.requests.get(id)!;
    const m = this.mandates.get(r.mandateId)!;
    if (m.revokedAt || m.endsAt < now.toISOString().slice(0, 10)) return Promise.reject(new MandateClosed());
    r.status = status;
    if (sentAt) r.sentAt = sentAt;
    r.nextAt = nextAt;
    r.followUps = followUps;
    r.updatedAt = now;
    this.events.push({ requestId: id, kind: status });
    return Promise.resolve();
  }

  retryLater(id: string, nextAt: Date): Promise<void> {
    this.requests.get(id)!.nextAt = nextAt;
    return Promise.resolve();
  }

  setStatus(id: string, status: string, now: Date): Promise<boolean> {
    const r = this.requests.get(id);
    if (!r || r.status === "cancelled") return Promise.resolve(false);
    r.status = status;
    r.nextAt = null;
    r.updatedAt = now;
    this.events.push({ requestId: id, kind: "status" });
    return Promise.resolve(true);
  }

  event(requestId: string, kind: string): Promise<void> {
    this.events.push({ requestId, kind });
    return Promise.resolve();
  }

  cleanup(): Promise<void> {
    this.cleanups++;
    return Promise.resolve();
  }

  /** The stored public key of a key id (test check). */
  hasClient(keyId: Uint8Array, pub: Uint8Array): boolean {
    const p = this.clients.get(hex(keyId));
    return p !== undefined && equal(p, pub);
  }
}

export class FakeHibp implements Hibp {
  calls = 0;
  answers: HibpResult[] = [];
  breachedAccount(_email: string): Promise<HibpResult> {
    this.calls++;
    return Promise.resolve(this.answers.shift() ?? { kind: "ok", breaches: [] });
  }
}

export class FakeMailer implements Mailer {
  sent: Mail[] = [];
  fail = false;
  send(m: Mail): Promise<boolean> {
    if (this.fail) return Promise.resolve(false);
    this.sent.push(m);
    return Promise.resolve(true);
  }
}

export function breach(name: string): Breach {
  return {
    name,
    title: name,
    domain: name.toLowerCase() + ".com",
    breach_date: "2020-01-01",
    added_date: "2020-02-01T00:00:00Z",
    pwn_count: 1000,
    data_classes: ["Email addresses", "Passwords"],
    is_verified: true,
    is_fabricated: false,
    is_spam_list: false,
    description: "A breach.",
  };
}

export const BASE = "http://localhost/privacy";

/** A signed privacy request, as the app sends it. */
export async function signed(
  key: TestKey,
  method: string,
  target: string,
  body: unknown,
  createdSec: number,
  extra: Partial<SignOpts> = {},
): Promise<Request> {
  const bytes = body === undefined ? new Uint8Array() : new TextEncoder().encode(JSON.stringify(body));
  const headers = await signedHeaders(key, { method, target, body: bytes, created: createdSec, ...extra });
  headers.set("privacy-key", b64url(key.pub));
  headers.set("x-forwarded-for", "203.0.113.7");
  if (bytes.length) headers.set("content-type", "application/json");
  return new Request(BASE + target, { method, headers, body: bytes.length ? bytes : undefined });
}
