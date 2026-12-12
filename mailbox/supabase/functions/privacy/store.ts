// The database side of the privacy function (migration 20261204120200_privacy.sql), behind
// an interface so routes_test.ts runs on memory. Postgres through the pooler in transaction
// mode (no prepared statements), as onepass_privacy_api.
import postgres from "postgres";

export interface EmailRow {
  emailSealed: Uint8Array;
  verifiedAt: Date | null;
  checkedAt: Date | null;
  breachNames: string[];
  resultSealed: Uint8Array | null;
}

export interface CodeRow {
  codeHash: Uint8Array;
  expiresAt: Date;
  attempts: number;
}

export interface MandateInput {
  keyId: Uint8Array;
  emailHmac: Uint8Array;
  sealedProfile: Uint8Array;
  mandateVersion: string;
  textSha256: string;
  signature: Uint8Array;
  startsAt: string;
  endsAt: string;
  ipHmac: Uint8Array;
  appVersion: string;
}

export interface RequestInput {
  brokerId: string;
  brokerName: string;
  brokerEmail: string | null;
  law: string;
  language: "en" | "fr";
}

export interface MandateRow {
  id: string;
  keyId: Uint8Array;
  startsAt: string;
  endsAt: string;
  revokedAt: Date | null;
  signature: Uint8Array;
}

export interface RequestRow {
  id: string;
  mandateId: string;
  brokerId: string;
  brokerName: string;
  brokerEmail: string | null;
  law: string;
  language: "en" | "fr";
  status: string;
  sentAt: Date | null;
  nextAt: Date | null;
  followUps: number;
  updatedAt: Date;
}

export interface DueRow extends RequestRow {
  sealedProfile: Uint8Array;
  mandate: MandateRow;
}

export class CapReached extends Error {}
export class MandateClosed extends Error {}

export interface Store {
  /** Records the nonce; false when it was seen already. */
  nonce(keyId: Uint8Array, nonce: Uint8Array, now: Date): Promise<boolean>;
  client(keyId: Uint8Array, publicKey: Uint8Array): Promise<void>;
  /** One unit of a counter; false at `max` for the window. */
  take(bucket: string, window: Date, max: number): Promise<boolean>;
  email(keyId: Uint8Array, emailHmac: Uint8Array): Promise<EmailRow | null>;
  /** Throws `CapReached` past five addresses. */
  saveCode(keyId: Uint8Array, emailHmac: Uint8Array, codeHash: Uint8Array, expiresAt: Date): Promise<void>;
  code(keyId: Uint8Array, emailHmac: Uint8Array): Promise<CodeRow | null>;
  failCode(keyId: Uint8Array, emailHmac: Uint8Array): Promise<void>;
  /** Marks the address verified (creates it) and drops the code. Throws `CapReached`. */
  verify(keyId: Uint8Array, emailHmac: Uint8Array, sealed: Uint8Array, now: Date): Promise<void>;
  checked(
    keyId: Uint8Array,
    emailHmac: Uint8Array,
    names: string[],
    resultSealed: Uint8Array,
    now: Date,
  ): Promise<void>;
  removeEmail(keyId: Uint8Array, emailHmac: Uint8Array): Promise<boolean>;
  createMandate(m: MandateInput, requests: RequestInput[], now: Date): Promise<string>;
  mandate(id: string): Promise<{ mandate: MandateRow; requests: RequestRow[] } | null>;
  revoke(id: string, now: Date): Promise<boolean>;
  due(now: Date, limit: number): Promise<DueRow[]>;
  /** Throws `MandateClosed` when the mandate was revoked or ended meanwhile. */
  markSent(
    id: string,
    status: "sent" | "follow_up_sent",
    sentAt: Date | null,
    nextAt: Date | null,
    followUps: number,
    now: Date,
  ): Promise<void>;
  retryLater(id: string, nextAt: Date): Promise<void>;
  setStatus(id: string, status: string, now: Date): Promise<boolean>;
  event(requestId: string, kind: string): Promise<void>;
  cleanup(now: Date): Promise<void>;
}

type Sql = ReturnType<typeof postgres>;

function code(e: unknown): string | undefined {
  return (e as { code?: string })?.code;
}

function u8(v: unknown): Uint8Array {
  return v instanceof Uint8Array ? v : new Uint8Array(v as ArrayBuffer);
}

function dateText(v: unknown): string {
  return v instanceof Date ? v.toISOString().slice(0, 10) : String(v);
}

function mandateRow(r: Record<string, unknown>): MandateRow {
  return {
    id: String(r.id),
    keyId: u8(r.key_id),
    startsAt: dateText(r.starts_at),
    endsAt: dateText(r.ends_at),
    revokedAt: (r.revoked_at as Date | null) ?? null,
    signature: u8(r.signature),
  };
}

function requestRow(r: Record<string, unknown>): RequestRow {
  return {
    id: String(r.id),
    mandateId: String(r.mandate_id),
    brokerId: String(r.broker_id),
    brokerName: String(r.broker_name),
    brokerEmail: (r.broker_email as string | null) ?? null,
    law: String(r.law),
    language: r.language === "fr" ? "fr" : "en",
    status: String(r.status),
    sentAt: (r.sent_at as Date | null) ?? null,
    nextAt: (r.next_at as Date | null) ?? null,
    followUps: Number(r.follow_ups),
    updatedAt: r.updated_at as Date,
  };
}

export function pgStore(url: string): Store {
  const sql: Sql = postgres(url, { prepare: false, max: 3, idle_timeout: 20 });
  return {
    async nonce(keyId, nonce, now) {
      const r = await sql`insert into onepass_privacy.nonces (key_id, nonce, seen_at)
        values (${keyId}, ${nonce}, ${now}) on conflict do nothing returning 1`;
      return r.length === 1;
    },
    async client(keyId, publicKey) {
      await sql`insert into onepass_privacy.clients (key_id, public_key) values (${keyId}, ${publicKey})
        on conflict (key_id) do nothing`;
    },
    async take(bucket, window, max) {
      const [r] = await sql`select onepass_privacy.take(${bucket}, ${window}, ${max}) as ok`;
      return r.ok === true;
    },
    async email(keyId, h) {
      const [r] = await sql`select email_sealed, verified_at, checked_at, breach_names, result_sealed
        from onepass_privacy.emails where key_id = ${keyId} and email_hmac = ${h}`;
      return r
        ? {
          emailSealed: u8(r.email_sealed),
          verifiedAt: r.verified_at,
          checkedAt: r.checked_at,
          breachNames: r.breach_names ?? [],
          resultSealed: r.result_sealed ? u8(r.result_sealed) : null,
        }
        : null;
    },
    async saveCode(keyId, h, codeHash, expiresAt) {
      const [n] = await sql`select count(*)::int as n from onepass_privacy.emails
        where key_id = ${keyId} and email_hmac <> ${h}`;
      if (n.n >= 5) throw new CapReached();
      await sql`insert into onepass_privacy.codes (key_id, email_hmac, code_hash, expires_at, attempts)
        values (${keyId}, ${h}, ${codeHash}, ${expiresAt}, 0)
        on conflict (key_id, email_hmac) do update set code_hash = excluded.code_hash,
          expires_at = excluded.expires_at, attempts = 0`;
    },
    async code(keyId, h) {
      const [r] = await sql`select code_hash, expires_at, attempts from onepass_privacy.codes
        where key_id = ${keyId} and email_hmac = ${h}`;
      return r ? { codeHash: u8(r.code_hash), expiresAt: r.expires_at, attempts: r.attempts } : null;
    },
    async failCode(keyId, h) {
      await sql`update onepass_privacy.codes set attempts = attempts + 1 where key_id = ${keyId} and email_hmac = ${h}`;
    },
    async verify(keyId, h, sealed, now) {
      try {
        await sql.begin(async (tx) => {
          await tx`insert into onepass_privacy.emails (key_id, email_hmac, email_sealed, verified_at)
            values (${keyId}, ${h}, ${sealed}, ${now})
            on conflict (key_id, email_hmac) do update set email_sealed = excluded.email_sealed,
              verified_at = excluded.verified_at`;
          await tx`delete from onepass_privacy.codes where key_id = ${keyId} and email_hmac = ${h}`;
        });
      } catch (e) {
        if (code(e) === "OP429") throw new CapReached();
        throw e;
      }
    },
    async checked(keyId, h, names, resultSealed, now) {
      await sql`update onepass_privacy.emails set checked_at = ${now}, breach_names = ${names},
        result_sealed = ${resultSealed} where key_id = ${keyId} and email_hmac = ${h}`;
    },
    async removeEmail(keyId, h) {
      const r = await sql`delete from onepass_privacy.emails where key_id = ${keyId} and email_hmac = ${h} returning 1`;
      await sql`delete from onepass_privacy.codes where key_id = ${keyId} and email_hmac = ${h}`;
      return r.length > 0;
    },
    async createMandate(m, requests, now) {
      return await sql.begin(async (tx) => {
        const [row] = await tx`insert into onepass_privacy.mandates
          (key_id, email_hmac, sealed_profile, mandate_version, text_sha256, signature, starts_at, ends_at, ip_hmac, app_version)
          values (${m.keyId}, ${m.emailHmac}, ${m.sealedProfile}, ${m.mandateVersion}, ${m.textSha256},
            ${m.signature}, ${m.startsAt}, ${m.endsAt}, ${m.ipHmac}, ${m.appVersion})
          returning id`;
        for (const r of requests) {
          const status = r.brokerEmail ? "queued" : "needs_action";
          const [req] = await tx`insert into onepass_privacy.agent_requests
            (mandate_id, broker_id, broker_name, broker_email, law, language, status, next_at)
            values (${row.id}, ${r.brokerId}, ${r.brokerName}, ${r.brokerEmail}, ${r.law}, ${r.language},
              ${status}, ${r.brokerEmail ? now : null})
            returning id`;
          await tx`insert into onepass_privacy.agent_events (request_id, kind) values (${req.id}, 'queued')`;
        }
        return String(row.id);
      });
    },
    async mandate(id) {
      const [m] = await sql`select * from onepass_privacy.mandates where id = ${id}`;
      if (!m) return null;
      const rs = await sql`select * from onepass_privacy.agent_requests where mandate_id = ${id} order by broker_name`;
      return { mandate: mandateRow(m), requests: rs.map(requestRow) };
    },
    async revoke(id, now) {
      const r = await sql`update onepass_privacy.mandates set revoked_at = ${now}
        where id = ${id} and revoked_at is null returning 1`;
      return r.length > 0;
    },
    async due(now, limit) {
      const rows = await sql`select r.*, m.sealed_profile, m.key_id as m_key_id, m.starts_at as m_starts_at,
          m.ends_at as m_ends_at, m.revoked_at as m_revoked_at, m.signature as m_signature
        from onepass_privacy.agent_requests r join onepass_privacy.mandates m on m.id = r.mandate_id
        where r.status in ('queued', 'sent', 'follow_up_sent') and r.next_at <= ${now}
          and m.revoked_at is null and m.ends_at >= ${now}::date and m.sealed_profile is not null
        order by r.next_at limit ${limit}`;
      return rows.map((r) => ({
        ...requestRow(r),
        sealedProfile: u8(r.sealed_profile),
        mandate: mandateRow({
          id: r.mandate_id,
          key_id: r.m_key_id,
          starts_at: r.m_starts_at,
          ends_at: r.m_ends_at,
          revoked_at: r.m_revoked_at,
          signature: r.m_signature,
        }),
      }));
    },
    async markSent(id, status, sentAt, nextAt, followUps, now) {
      try {
        await sql`update onepass_privacy.agent_requests set status = ${status},
          sent_at = coalesce(${sentAt}, sent_at), next_at = ${nextAt}, follow_ups = ${followUps}, updated_at = ${now}
          where id = ${id}`;
      } catch (e) {
        if (code(e) === "OP403") throw new MandateClosed();
        throw e;
      }
      await sql`insert into onepass_privacy.agent_events (request_id, kind) values (${id}, ${status})`;
    },
    async retryLater(id, nextAt) {
      await sql`update onepass_privacy.agent_requests set next_at = ${nextAt} where id = ${id}`;
    },
    async setStatus(id, status, now) {
      const r = await sql`update onepass_privacy.agent_requests set status = ${status}, next_at = null,
        updated_at = ${now} where id = ${id} and status <> 'cancelled' returning 1`;
      if (r.length > 0) {
        await sql`insert into onepass_privacy.agent_events (request_id, kind) values (${id}, 'status')`;
      }
      return r.length > 0;
    },
    async event(requestId, kind) {
      await sql`insert into onepass_privacy.agent_events (request_id, kind) values (${requestId}, ${kind})`;
    },
    async cleanup(now) {
      await sql`select onepass_privacy.cleanup(${now})`;
    },
  };
}
