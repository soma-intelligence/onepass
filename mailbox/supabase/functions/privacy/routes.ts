// Routes of the privacy function (spec 2026-12-04-privacy-suite-design.md, sections 4, 7, 8).
// Every route but /v1/config is signed with the account's privacy key (the mailbox request
// signature, verified by ../mailbox/verify.ts) and names the key in `Privacy-Key`. Addresses
// never reach a log: errors are mapped to codes before anything is printed.
import { checkRequest, edVerify, verifySignature } from "../mailbox/verify.ts";
import { clientAddress, ipKeyer, type IpSource } from "../mailbox/ip.ts";
import { cronAuthorized } from "../_shared/cron.ts";
import { b64, equal, hex, hmac, openAtRest, openSealed, sealAtRest, sha256, unb64 } from "./crypto.ts";
import type { Hibp } from "./hibp.ts";
import { agentFollowUp, agentLetter, codeMail, nextFollowUp, parseProfile } from "./letters.ts";
import type { Mailer } from "./mailer.ts";
import { CapReached, MandateClosed, type Store } from "./store.ts";

export const PREFIX = "/privacy";
export const MANDATE_VERSION = "mandate_v1";
const SMALL = 1024;
const MANDATE_MAX = 128 * 1024;
const CODE_TTL_MS = 10 * 60_000;
const CODE_ATTEMPTS = 5;
const CACHE_MS = 24 * 3600_000;
const HIBP_PER_MINUTE = 8;
const LOOKUPS_PER_DAY = 10;
const CODES_PER_HOUR = 5;
const TICK_LIMIT = 20;
const MAX_FOLLOW_UPS = 2;
const MAX_BROKERS = 700;

export interface AgentConfig {
  enabled: boolean;
  key: { privateKey: CryptoKey; publicKey: Uint8Array } | null;
  from: string;
  replyTo: string;
  postal: string;
}

export interface Deps {
  store: Store;
  hibp: Hibp | null;
  mailer: Mailer | null;
  codeFrom: string;
  emailHmacSecret: Uint8Array;
  atRestKey: Uint8Array;
  ipSecret: Uint8Array;
  ipSource: IpSource;
  agent: AgentConfig;
  cronKey: string;
  operatorKey: string;
  now: () => number;
  /** Six digits; injectable for tests. */
  randomCode?: () => string;
  /** Structured log line (never an address). */
  log?: (line: Record<string, unknown>) => void;
}

type ErrorCode =
  | "bad_request"
  | "bad_signature"
  | "stale_request"
  | "replayed"
  | "not_verified"
  | "bad_code"
  | "quota"
  | "pending"
  | "not_configured"
  | "disabled"
  | "not_found"
  | "no_route"
  | "unavailable";

const STATUS: Record<ErrorCode, number> = {
  bad_request: 400,
  bad_signature: 401,
  stale_request: 401,
  replayed: 401,
  not_verified: 403,
  bad_code: 403,
  quota: 429,
  pending: 429,
  not_configured: 501,
  disabled: 503,
  not_found: 404,
  no_route: 404,
  unavailable: 503,
};

export class Fail extends Error {
  constructor(readonly code: ErrorCode, readonly retryAfter: number | null = null) {
    super(code);
  }
}

function json(status: number, body: unknown, retryAfter: number | null = null): Response {
  const headers: Record<string, string> = { "content-type": "application/json", "cache-control": "no-store" };
  if (retryAfter !== null) headers["retry-after"] = String(retryAfter);
  return new Response(JSON.stringify(body), { status, headers });
}

/** The address trimmed and lowercased, or null (same rule as core privacy::emails::normalize). */
export function normalizeEmail(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const s = raw.trim().toLowerCase();
  if (!s || s.length > 254) return null;
  const at = s.indexOf("@");
  if (at < 1 || at !== s.lastIndexOf("@") || at > 64) return null;
  // control characters are what this strips.
  // deno-lint-ignore no-control-regex
  if (/[\s"<>()[\],;:\\\u0000-\u001f\u007f]/.test(s)) return null;
  const labels = s.slice(at + 1).split(".");
  if (labels.length < 2) return null;
  if (labels.some((l) => !l || l.length > 63 || l.startsWith("-") || l.endsWith("-"))) return null;
  return s;
}

function window(nowMs: number, sizeMs: number): Date {
  return new Date(Math.floor(nowMs / sizeMs) * sizeMs);
}

async function readBody(req: Request, max: number): Promise<Uint8Array> {
  const len = req.headers.get("content-length");
  if (len !== null && Number(len) > max) throw new Fail("bad_request");
  const buf = new Uint8Array(await req.arrayBuffer());
  if (buf.length > max) throw new Fail("bad_request");
  return buf;
}

function parseJson(body: Uint8Array): Record<string, unknown> {
  try {
    const v = JSON.parse(new TextDecoder().decode(body));
    if (v && typeof v === "object" && !Array.isArray(v)) return v;
  } catch {
    // fall through
  }
  throw new Fail("bad_request");
}

interface Caller {
  keyId: Uint8Array;
  publicKey: Uint8Array;
}

/** Signature, skew, key fingerprint and nonce of a signed call. */
async function authenticate(deps: Deps, req: Request, target: string, body: Uint8Array): Promise<Caller> {
  const raw = req.headers.get("privacy-key");
  let publicKey: Uint8Array;
  try {
    publicKey = unb64(raw ?? "");
  } catch {
    throw new Fail("bad_signature");
  }
  if (publicKey.length !== 32) throw new Fail("bad_signature");
  const nowMs = deps.now();
  let checked;
  try {
    checked = checkRequest(req.method, target, req.headers, body, Math.floor(nowMs / 1000));
    await verifySignature(checked, publicKey);
  } catch (e) {
    throw new Fail((e as { code?: string })?.code === "stale_request" ? "stale_request" : "bad_signature");
  }
  const keyId = checked.params.keyid;
  if (!(await deps.store.nonce(keyId, checked.params.nonce, new Date(nowMs)))) throw new Fail("replayed");
  await deps.store.client(keyId, publicKey);
  return { keyId, publicKey };
}

async function emailHmac(deps: Deps, email: string): Promise<Uint8Array> {
  return await hmac(deps.emailHmacSecret, "email:" + email);
}

async function codeHash(deps: Deps, keyId: Uint8Array, h: Uint8Array, code: string): Promise<Uint8Array> {
  return await hmac(deps.emailHmacSecret, `code:${hex(keyId)}:${hex(h)}:${code}`);
}

function sixDigits(): string {
  const b = crypto.getRandomValues(new Uint32Array(1))[0];
  return String(b % 1_000_000).padStart(6, "0");
}

// ---------------------------------------------------------------- email routes

async function sendCode(deps: Deps, req: Request, c: Caller, body: Record<string, unknown>): Promise<Response> {
  if (!deps.hibp || !deps.mailer) throw new Fail("not_configured");
  const email = normalizeEmail(body.email);
  if (!email) throw new Fail("bad_request");
  const nowMs = deps.now();
  const hour = window(nowMs, 3600_000);
  const ip = await ipKeyer(deps.ipSecret)(nowMs, clientAddress(req.headers, deps.ipSource));
  if (
    !(await deps.store.take(`code:key:${hex(c.keyId)}`, hour, CODES_PER_HOUR)) ||
    !(await deps.store.take(`code:ip:${hex(ip)}`, hour, CODES_PER_HOUR))
  ) {
    throw new Fail("quota", 3600);
  }
  const h = await emailHmac(deps, email);
  const code = (deps.randomCode ?? sixDigits)();
  try {
    await deps.store.saveCode(c.keyId, h, await codeHash(deps, c.keyId, h, code), new Date(nowMs + CODE_TTL_MS));
  } catch (e) {
    if (e instanceof CapReached) throw new Fail("quota");
    throw e;
  }
  const mail = codeMail(code);
  if (!(await deps.mailer.send({ from: deps.codeFrom, to: email, subject: mail.subject, text: mail.text }))) {
    throw new Fail("unavailable", 60);
  }
  return json(200, { status: "sent", expires_in: CODE_TTL_MS / 1000 });
}

async function verifyCode(deps: Deps, c: Caller, body: Record<string, unknown>): Promise<Response> {
  const email = normalizeEmail(body.email);
  const code = typeof body.code === "string" ? body.code.trim() : "";
  if (!email || !/^[0-9]{6}$/.test(code)) throw new Fail("bad_request");
  const h = await emailHmac(deps, email);
  const row = await deps.store.code(c.keyId, h);
  const nowMs = deps.now();
  if (!row || row.expiresAt.getTime() < nowMs || row.attempts >= CODE_ATTEMPTS) throw new Fail("bad_code");
  if (!equal(row.codeHash, await codeHash(deps, c.keyId, h, code))) {
    await deps.store.failCode(c.keyId, h);
    throw new Fail("bad_code");
  }
  const sealed = await sealAtRest(deps.atRestKey, email, h);
  try {
    await deps.store.verify(c.keyId, h, sealed, new Date(nowMs));
  } catch (e) {
    if (e instanceof CapReached) throw new Fail("quota");
    throw e;
  }
  return json(200, { status: "verified" });
}

async function check(deps: Deps, c: Caller, body: Record<string, unknown>): Promise<Response> {
  if (!deps.hibp) throw new Fail("not_configured");
  const email = normalizeEmail(body.email);
  if (!email) throw new Fail("bad_request");
  const h = await emailHmac(deps, email);
  const row = await deps.store.email(c.keyId, h);
  if (!row || !row.verifiedAt) throw new Fail("not_verified");
  const nowMs = deps.now();
  if (row.checkedAt && row.resultSealed && nowMs - row.checkedAt.getTime() < CACHE_MS) {
    const cached = JSON.parse(new TextDecoder().decode(await openAtRest(deps.atRestKey, row.resultSealed, h)));
    return json(200, {
      status: "ok",
      checked_at: Math.floor(row.checkedAt.getTime() / 1000),
      cached: true,
      new_breaches: [],
      breaches: cached,
    });
  }
  if (!(await deps.store.take(`lookup:${hex(c.keyId)}`, window(nowMs, 86_400_000), LOOKUPS_PER_DAY))) {
    throw new Fail("quota", 3600);
  }
  if (!(await deps.store.take("hibp", window(nowMs, 60_000), HIBP_PER_MINUTE))) {
    return json(200, { status: "pending", retry_after: 60 });
  }
  const r = await deps.hibp.breachedAccount(email);
  if (r.kind === "rate") return json(200, { status: "pending", retry_after: r.retryAfter });
  if (r.kind === "error") {
    deps.log?.({ message: "hibp_error", status: r.status });
    throw new Fail("unavailable", 300);
  }
  const names = r.breaches.map((b) => b.name);
  const known = new Set(row.breachNames);
  const fresh = row.checkedAt ? names.filter((n) => !known.has(n)) : [];
  const sealed = await sealAtRest(deps.atRestKey, JSON.stringify(r.breaches), h);
  await deps.store.checked(c.keyId, h, names, sealed, new Date(nowMs));
  return json(200, {
    status: "ok",
    checked_at: Math.floor(nowMs / 1000),
    cached: false,
    new_breaches: fresh,
    breaches: r.breaches,
  });
}

async function remove(deps: Deps, c: Caller, body: Record<string, unknown>): Promise<Response> {
  const email = normalizeEmail(body.email);
  if (!email) throw new Fail("bad_request");
  await deps.store.removeEmail(c.keyId, await emailHmac(deps, email));
  return json(200, { status: "removed" });
}

// ---------------------------------------------------------------- agent routes

/** The bytes a mandate signature covers (core privacy::key::mandate_message). */
export async function mandateMessage(
  textSha: string,
  starts: string,
  ends: string,
  sealed: Uint8Array,
  brokerIds: string[],
): Promise<Uint8Array> {
  const s = `cleon-privacy-mandate-v1\n${textSha}\n${starts}\n${ends}\n${hex(await sha256(sealed))}\n${
    hex(await sha256(brokerIds.join("\n")))
  }`;
  return new TextEncoder().encode(s);
}

const DATE = /^\d{4}-\d{2}-\d{2}$/;

function dayNumber(d: string): number {
  return Math.floor(Date.parse(d + "T00:00:00Z") / 86_400_000);
}

async function createMandate(deps: Deps, req: Request, c: Caller, body: Record<string, unknown>): Promise<Response> {
  if (!deps.agent.enabled || !deps.agent.key || !deps.mailer) throw new Fail("disabled");
  const email = normalizeEmail(body.email);
  const { mandate_version, text_sha256, starts, ends, signature, sealed_profile, brokers } = body;
  if (
    !email || mandate_version !== MANDATE_VERSION || typeof text_sha256 !== "string" ||
    !/^[0-9a-f]{64}$/.test(text_sha256) || typeof starts !== "string" || typeof ends !== "string" ||
    !DATE.test(starts) || !DATE.test(ends) || typeof signature !== "string" ||
    typeof sealed_profile !== "string" || !Array.isArray(brokers) || brokers.length < 1 ||
    brokers.length > MAX_BROKERS
  ) {
    throw new Fail("bad_request");
  }
  const today = Math.floor(deps.now() / 86_400_000);
  const s = dayNumber(starts), e = dayNumber(ends);
  if (!(Math.abs(s - today) <= 2 && e > s && e - s <= 365)) throw new Fail("bad_request");
  const list = [];
  const seen = new Set<string>();
  for (const b of brokers) {
    const o = b as Record<string, unknown>;
    const id = o?.id, name = o?.name, law = o?.law, language = o?.language;
    if (
      typeof id !== "string" || !/^[a-z0-9-]{1,80}$/.test(id) || seen.has(id) || typeof name !== "string" ||
      !name.trim() || name.length > 200 || !["gdpr", "ccpa", "us_state", "iowa"].includes(law as string) ||
      (language !== "en" && language !== "fr")
    ) {
      throw new Fail("bad_request");
    }
    const brokerEmail = o.email === null || o.email === undefined ? null : normalizeEmail(o.email);
    if (o.email && !brokerEmail) throw new Fail("bad_request");
    seen.add(id);
    list.push({
      brokerId: id,
      brokerName: name.trim(),
      brokerEmail,
      law: law as string,
      language: language as "en" | "fr",
    });
  }
  const h = await emailHmac(deps, email);
  const row = await deps.store.email(c.keyId, h);
  if (!row || !row.verifiedAt) throw new Fail("not_verified");
  let sealed: Uint8Array, sig: Uint8Array;
  try {
    sealed = unb64(sealed_profile);
    sig = unb64(signature);
  } catch {
    throw new Fail("bad_request");
  }
  if (sealed.length > 96 * 1024 || sig.length !== 64) throw new Fail("bad_request");
  const msg = await mandateMessage(text_sha256, starts, ends, sealed, list.map((b) => b.brokerId));
  if (!(await edVerify(c.publicKey, msg, sig))) throw new Fail("bad_signature");
  let profile;
  try {
    profile = parseProfile(new TextDecoder().decode(await openSealed(deps.agent.key, sealed)));
  } catch {
    profile = null;
  }
  if (!profile || profile.email !== email || hex(await sha256(profile.mandate_text)) !== text_sha256) {
    throw new Fail("bad_request");
  }
  const nowMs = deps.now();
  const ip = await ipKeyer(deps.ipSecret)(nowMs, clientAddress(req.headers, deps.ipSource));
  const id = await deps.store.createMandate(
    {
      keyId: c.keyId,
      emailHmac: h,
      sealedProfile: sealed,
      mandateVersion: MANDATE_VERSION,
      textSha256: text_sha256,
      signature: sig,
      startsAt: starts,
      endsAt: ends,
      ipHmac: ip,
      appVersion: typeof body.app_version === "string" ? body.app_version.slice(0, 40) : "",
    },
    list,
    new Date(nowMs),
  );
  return json(200, { id });
}

async function owned(deps: Deps, c: Caller, id: string) {
  const m = await deps.store.mandate(id);
  if (!m || !equal(m.mandate.keyId, c.keyId)) throw new Fail("not_found");
  return m;
}

async function mandateStatus(deps: Deps, c: Caller, id: string): Promise<Response> {
  const { mandate, requests } = await owned(deps, c, id);
  return json(200, {
    id: mandate.id,
    starts: mandate.startsAt,
    ends: mandate.endsAt,
    revoked: mandate.revokedAt !== null,
    requests: requests.map((r) => ({
      id: r.id,
      broker_id: r.brokerId,
      status: r.status,
      sent_at: r.sentAt ? Math.floor(r.sentAt.getTime() / 1000) : null,
      follow_ups: r.followUps,
      updated_at: Math.floor(r.updatedAt.getTime() / 1000),
    })),
  });
}

async function revoke(deps: Deps, c: Caller, id: string): Promise<Response> {
  await owned(deps, c, id);
  await deps.store.revoke(id, new Date(deps.now()));
  return json(200, { status: "revoked" });
}

function plus(address: string, tag: string): string {
  const at = address.lastIndexOf("@");
  return at > 0 ? `${address.slice(0, at)}+${tag}${address.slice(at)}` : address;
}

/** Sends what is due: first letters, then follow-ups at the legal deadlines (spec 7.3). */
export async function tick(deps: Deps): Promise<{ sent: number; failed: number }> {
  const nowMs = deps.now();
  const now = new Date(nowMs);
  await deps.store.cleanup(now);
  if (!deps.agent.enabled || !deps.agent.key || !deps.mailer) return { sent: 0, failed: 0 };
  const due = await deps.store.due(now, TICK_LIMIT);
  const profiles = new Map<string, ReturnType<typeof parseProfile>>();
  let sent = 0, failed = 0;
  for (const r of due) {
    if (!r.brokerEmail) continue;
    if (!profiles.has(r.mandateId)) {
      let p = null;
      try {
        p = parseProfile(new TextDecoder().decode(await openSealed(deps.agent.key, r.sealedProfile)));
      } catch {
        p = null;
      }
      profiles.set(r.mandateId, p);
    }
    const p = profiles.get(r.mandateId);
    if (!p) {
      failed++;
      await deps.store.event(r.id, "send_failed");
      await deps.store.retryLater(r.id, new Date(nowMs + 86_400_000));
      continue;
    }
    const ctx = {
      postal: deps.agent.postal,
      replyTo: plus(deps.agent.replyTo, r.id.slice(0, 8)),
      mandateDate: r.mandate.startsAt,
      mandateEnd: r.mandate.endsAt,
      signatureFingerprint: hex(r.mandate.keyId),
    };
    const first = r.status === "queued";
    const letter = first
      ? agentLetter(r.law, r.language, p, ctx)
      : agentFollowUp(r.law, r.language, p, ctx, (r.sentAt ?? now).toISOString().slice(0, 10));
    const ok = await deps.mailer.send({
      from: deps.agent.from,
      to: r.brokerEmail,
      replyTo: ctx.replyTo,
      subject: letter.subject,
      text: letter.text,
      attachments: [letter.attachment],
    });
    if (!ok) {
      failed++;
      await deps.store.event(r.id, "send_failed");
      await deps.store.retryLater(r.id, new Date(nowMs + 3600_000));
      continue;
    }
    const followUps = first ? 0 : r.followUps + 1;
    const next = followUps < MAX_FOLLOW_UPS ? nextFollowUp(r.law, now) : null;
    try {
      await deps.store.markSent(r.id, first ? "sent" : "follow_up_sent", first ? now : null, next, followUps, now);
      sent++;
    } catch (e) {
      if (!(e instanceof MandateClosed)) throw e;
    }
  }
  deps.log?.({ message: "agent_tick", sent, failed });
  return { sent, failed };
}

const OPERATOR_STATUSES = new Set(["needs_confirmation", "completed", "refused", "needs_action"]);

// ---------------------------------------------------------------------- router

type Handler = (
  deps: Deps,
  req: Request,
  c: Caller,
  body: Record<string, unknown>,
  groups: string[],
) => Promise<Response>;

interface Route {
  method: string;
  re: RegExp;
  max: number;
  run: Handler;
}

const UUID = "([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})";

const SIGNED: Route[] = [
  { method: "POST", re: /^\/v1\/emails\/code$/, max: SMALL, run: (d, r, c, b) => sendCode(d, r, c, b) },
  { method: "POST", re: /^\/v1\/emails\/verify$/, max: SMALL, run: (d, _r, c, b) => verifyCode(d, c, b) },
  { method: "POST", re: /^\/v1\/emails\/check$/, max: SMALL, run: (d, _r, c, b) => check(d, c, b) },
  { method: "POST", re: /^\/v1\/emails\/remove$/, max: SMALL, run: (d, _r, c, b) => remove(d, c, b) },
  { method: "POST", re: /^\/v1\/agent\/mandates$/, max: MANDATE_MAX, run: (d, r, c, b) => createMandate(d, r, c, b) },
  {
    method: "GET",
    re: new RegExp(`^/v1/agent/mandates/${UUID}$`),
    max: 0,
    run: (d, _r, c, _b, g) => mandateStatus(d, c, g[0]),
  },
  {
    method: "POST",
    re: new RegExp(`^/v1/agent/mandates/${UUID}/revoke$`),
    max: SMALL,
    run: (d, _r, c, _b, g) => revoke(d, c, g[0]),
  },
];

export function handler(deps: Deps): (req: Request) => Promise<Response> {
  return async (req) => {
    try {
      const url = new URL(req.url);
      if (!url.pathname.startsWith(PREFIX + "/")) throw new Fail("no_route");
      const path = url.pathname.slice(PREFIX.length);
      if (req.method === "GET" && path === "/v1/config") {
        return json(200, {
          hibp: deps.hibp !== null && deps.mailer !== null,
          agent: deps.agent.enabled && deps.agent.key !== null && deps.mailer !== null,
          agent_seal_key: deps.agent.key ? b64(deps.agent.key.publicKey) : null,
          mandate_version: MANDATE_VERSION,
          attribution: "https://haveibeenpwned.com",
        });
      }
      if (req.method === "POST" && path === "/v1/agent/tick") {
        if (!(await cronAuthorized(req.headers.get("authorization"), deps.cronKey))) throw new Fail("bad_signature");
        return json(200, await tick(deps));
      }
      const op = new RegExp(`^/v1/agent/requests/${UUID}/status$`).exec(path);
      if (req.method === "POST" && op) {
        if (!(await cronAuthorized(req.headers.get("authorization"), deps.operatorKey))) {
          throw new Fail("bad_signature");
        }
        const body = parseJson(await readBody(req, SMALL));
        if (typeof body.status !== "string" || !OPERATOR_STATUSES.has(body.status)) throw new Fail("bad_request");
        if (!(await deps.store.setStatus(op[1], body.status, new Date(deps.now())))) throw new Fail("not_found");
        return json(200, { status: body.status });
      }
      for (const route of SIGNED) {
        const m = route.re.exec(path);
        if (!m || route.method !== req.method) continue;
        const raw = route.max > 0 ? await readBody(req, route.max) : new Uint8Array();
        const caller = await authenticate(deps, req, path + url.search, raw);
        const body = route.max > 0 ? parseJson(raw) : {};
        return await route.run(deps, req, caller, body, m.slice(1));
      }
      throw new Fail("no_route");
    } catch (e) {
      if (e instanceof Fail) {
        return json(STATUS[e.code], { error: e.code }, e.retryAfter);
      }
      deps.log?.({ message: "privacy_internal_error", error: (e as Error)?.name ?? "unknown" });
      return json(503, { error: "unavailable" }, 30);
    }
  };
}
