// Routes of spec 4.6 and the order of checks of spec 4.7. Per request:
// routing, bounded body read, signature headers, skew, digest (no SQL so
// far), the per-IP gate and the key lookup (one committed transaction),
// Ed25519, strict body decode, one entry point in one transaction, then the
// response. The database, Storage and the clock are injected (index.ts).
//
// Body caps: a route whose body must be empty (every GET and DELETE) reads
// none, a route of small messages at most SMALL_BODY, and only commit, the
// blob routes, rendezvous frames and drops take more. On the signed routes
// of large bodies (commit and the two blob routes) the signature headers,
// the skew, the per-IP gate and the key lookup come before the body is read:
// a request with no valid credential is refused, and counted by the gate,
// before 4 MiB are buffered and hashed. The digest and Ed25519 follow the
// read as on every other route.
import * as proto from "./proto.ts";
import { CODES, isSqlCode, Refusal } from "./errors.ts";
import { a, type Arg, type Db, type Fn, refusalFromSqlError, type Row } from "./db.ts";
import type { Signer } from "./storage.ts";
import { clientAddress, ipKeyer, type IpSource } from "./ip.ts";
import { JwksCache, sessionNonce, type SsoRow, verifyWithIssuer } from "./sso.ts";
import {
  BadKey,
  checkBody,
  type Checked,
  checkHeaders,
  checkRequest,
  edVerify,
  importCredentialKey,
  verifySignature,
} from "./verify.ts";

/** The function's own prefix in the path the gateway hands over. */
export const PREFIX = "/mailbox";
/** Step of the rendezvous long poll. */
export const RDV_POLL_MS = 500;
/**
 * Body cap of the routes of small messages (create, enroll, grants, roles,
 * locator, locate, children, org-invites, push): the largest of them, a
 * SetPush with a 4096 byte token, is far below it.
 */
export const SMALL_BODY = 8 << 10;
/** Upload URLs signed at once by one announce (Storage round trips in flight). */
export const SIGN_PARALLEL = 16;

export interface Deps {
  db: Db;
  signer: Signer;
  /** MAILBOX_IP_HMAC_SECRET. */
  ipSecret: Uint8Array;
  /** Where the client address is read (ip.ts). */
  ipSource: IpSource;
  /** MAILBOX_OPEN_SIGNUP=true: self-host, no invite. */
  openSignup: boolean;
  publishableKey: string | undefined;
  realtimeUrl: string | undefined;
  /** Milliseconds since the epoch. */
  now(): number;
  sleep(ms: number): Promise<void>;
  /** OIDC signing keys of the org IdPs (sso.ts); one over fetch when absent. */
  jwks?: JwksCache;
}

// ----------------------------------------------------------------- helpers

function hex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

function unhex(s: string): Uint8Array {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

function same(x: Uint8Array, y: Uint8Array): boolean {
  return x.length === y.length && x.every((v, i) => v === y[i]);
}

function compare(x: Uint8Array, y: Uint8Array): number {
  for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i] - y[i];
  return x.length - y.length;
}

const NO_STORE = { "cache-control": "no-store" };

function postcard(body: Uint8Array, status = 200): Response {
  return new Response(body as BodyInit, { status, headers: { "content-type": proto.CONTENT_TYPE, ...NO_STORE } });
}

function empty(status: number): Response {
  return new Response(null, { status, headers: NO_STORE });
}

export function errorResponse(r: Refusal): Response {
  const { status, wire } = CODES[r.code];
  const headers: Record<string, string> = { "content-type": proto.CONTENT_TYPE, ...NO_STORE };
  if (r.retryAfter !== null) headers["retry-after"] = String(r.retryAfter);
  const body = proto.encodeError({ code: wire, retry_after: r.retryAfter });
  return new Response(body as BodyInit, { status, headers });
}

/** The leading status of an in-band answer, as a refusal (null for ok). */
function inBand(row: Row | undefined): Refusal | null {
  if (!row) return new Refusal("retry");
  if (row.status === "ok") return null;
  if (isSqlCode(row.status)) {
    const ra = row.retry_after;
    return new Refusal(row.status, row.status === "rate_limited" && typeof ra === "number" ? ra : null);
  }
  return new Refusal("retry");
}

/** One SQL call in its own transaction; raised refusals mapped. */
async function call(db: Db, fn: Fn, args: Arg[]): Promise<Row[]> {
  try {
    return await db.transaction((tx) => tx.call(fn, args));
  } catch (e) {
    throw refusalFromSqlError(e);
  }
}

/**
 * The refusal of a body over the cap: malformed on a route whose body must
 * be empty (as the route itself would say), 413 otherwise.
 */
function overCap(max: number): Refusal {
  return new Refusal(max === 0 ? "malformed" : "too_large");
}

/** Refuses a Content-Length over `max` (or not a number) without reading anything. */
function checkLength(req: Request, max: number) {
  const len = req.headers.get("content-length");
  if (len !== null && (!/^[0-9]+$/.test(len) || Number(len) > max)) throw overCap(max);
}

/** Body bytes, at most `max`: refused as soon as more is announced or read. */
async function readBody(req: Request, max: number): Promise<Uint8Array> {
  checkLength(req, max);
  if (!req.body) return new Uint8Array();
  const reader = req.body.getReader();
  const parts: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > max) {
      await reader.cancel().catch(() => {});
      throw overCap(max);
    }
    parts.push(value);
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

function decode<T, I>(f: (b: I) => T, body: I): T {
  try {
    return f(body);
  } catch {
    throw new Refusal("malformed");
  }
}

// ------------------------------------------------------------------ routes

type Auth = "none" | "signed" | "body_key";
type Query = "none" | "changes" | "wait";

interface Ctx {
  deps: Deps;
  req: Request;
  target: string;
  query: string;
  groups: string[];
  body: Uint8Array;
  /** The request's IP key, computed once (ip.ts). */
  ipKey: () => Promise<Uint8Array>;
  nowSecs: number;
  checked?: Checked;
  /** The credential's key, when the route looked it up before reading the body. */
  key?: Uint8Array;
  /** The offer switch of GET /v1/offer, cached for the life of the handler. */
  offer: OfferCache;
}

interface Route {
  method: string;
  re: RegExp;
  auth: Auth;
  query: Query;
  maxBody: number;
  run: (c: Ctx) => Promise<Response>;
}

const H = "([0-9a-f]{32})";
const MB = `/v1/mailboxes/${H}`;

/** Common leading arguments of the signed entry points. */
function signedArgs(c: Ctx, mailbox: Uint8Array): Arg[] {
  const p = c.checked!.params;
  return [a.bytea(p.keyid), a.bytea(p.nonce), a.timestamptz(new Date(Number(p.created) * 1000)), a.bytea(mailbox)];
}

function requireEmpty(c: Ctx) {
  if (c.body.length !== 0) throw new Refusal("malformed");
}

/**
 * Per-IP gate and key lookup in one committed transaction. Returns the
 * credential's public key, not yet checked against any signature.
 */
async function lookupKey(
  db: Db,
  ipKey: () => Promise<Uint8Array>,
  mailbox: Uint8Array,
  credential: Uint8Array,
): Promise<Uint8Array> {
  const ipk = await ipKey();
  let out: { refusal: Refusal | null; key: Uint8Array | null };
  try {
    out = await db.transaction(async (tx) => {
      const gate = inBand((await tx.call("ip_gate", [a.bytea(ipk)]))[0]);
      if (gate) return { refusal: gate, key: null };
      const rows = await tx.call("credential_key", [a.bytea(mailbox), a.bytea(credential)]);
      const r = rows[0];
      if (!r || r.status === "unknown_credential") {
        return { refusal: new Refusal("unknown_credential"), key: null };
      }
      const refused = inBand(r);
      if (refused) return { refusal: refused, key: null };
      return { refusal: null, key: r.public_key instanceof Uint8Array ? r.public_key : null };
    });
  } catch (e) {
    throw refusalFromSqlError(e);
  }
  if (out.refusal) throw out.refusal;
  if (!out.key) throw new Refusal("retry");
  return out.key;
}

/** A signed route whose key is an enrolled credential of the path mailbox. */
async function authenticate(c: Ctx, mailbox: Uint8Array) {
  const key = c.key ?? await lookupKey(c.deps.db, c.ipKey, mailbox, c.checked!.params.keyid);
  await verifySignature(c.checked!, key);
}

/**
 * `f` over `items`, at most `limit` calls in flight, results in the order of
 * `items`. The first failure is thrown once the calls in flight settle; no
 * new call starts after it.
 */
export async function mapBounded<T, R>(items: T[], limit: number, f: (x: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  let failed = false;
  const worker = async () => {
    while (!failed && next < items.length) {
      const i = next++;
      try {
        out[i] = await f(items[i]);
      } catch (e) {
        failed = true;
        throw e;
      }
    }
  };
  const settled = await Promise.allSettled(
    Array.from({ length: Math.min(Math.max(limit, 1), items.length) }, worker),
  );
  const bad = settled.find((r) => r.status === "rejected");
  if (bad) throw (bad as PromiseRejectedResult).reason;
  return out;
}

function record(r: Row) {
  return {
    seq: r.seq as bigint,
    kind: r.kind as number,
    id: r.id as Uint8Array,
    version: r.version as bigint,
    body: r.deleted
      ? null
      : r.data instanceof Uint8Array
      ? { Inline: r.data }
      : { Blob: { sha256: r.blob_sha256 as Uint8Array, size: r.size as number } },
  };
}

/** Rough postcard size of a record: its data plus a generous fixed part. */
const RECORD_OVERHEAD = 96;

async function changes(c: Ctx): Promise<Response> {
  const m = unhex(c.groups[0]);
  await authenticate(c, m);
  requireEmpty(c);
  const q = decode(proto.parseChangesQuery, c.query) as { after: bigint; limit: number; full: boolean };
  const rows = await call(c.deps.db, "api_changes", [
    ...signedArgs(c, m),
    a.bigint(q.after),
    a.integer(q.limit),
    a.boolean(q.full),
  ]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  const first = rows[0];
  const head = first.head as bigint;
  const records = [];
  let size = 64;
  let read = 0;
  for (const r of rows) {
    if (r.seq === null || r.seq === undefined) continue;
    // Never above the head of this page (SQL bounds it too: a commit between
    // its two reads must not reach the page, which the proto would refuse).
    if ((r.seq as bigint) > head) break;
    read++;
    size += RECORD_OVERHEAD + (r.data instanceof Uint8Array ? r.data.length : 0);
    if (size > proto.PAGE_MAX_BYTES) break;
    records.push(record(r));
  }
  // A record holds 16 KiB inline at most, so the first one always fits; an
  // empty page here would end the client's fetch early, never send it.
  if (read > 0 && records.length === 0) throw new Refusal("retry");
  const last = records.length ? records[records.length - 1].seq : null;
  return postcard(proto.encodeChanges({
    incarnation: first.incarnation,
    min_cursor: first.min_cursor,
    head,
    records,
    next_after: last ?? q.after,
    more: last !== null && last < head,
  }));
}

async function info(c: Ctx): Promise<Response> {
  const m = unhex(c.groups[0]);
  await authenticate(c, m);
  requireEmpty(c);
  const rows = await call(c.deps.db, "api_mailbox_info", signedArgs(c, m));
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  const r = rows[0];
  return postcard(proto.encodeInfo({
    incarnation: r.incarnation,
    wake_topic: r.wake_topic,
    min_cursor: r.min_cursor,
    limits: {
      max_bytes: r.max_bytes,
      max_records: r.max_records,
      max_credentials: r.max_credentials,
      req_per_min: r.req_per_min,
      max_commit_ops: r.max_commit_ops,
    },
    usage: { bytes: r.bytes_used, records: r.records_count, credentials: r.credentials_count },
  }));
}

async function recordRoute(c: Ctx): Promise<Response> {
  const m = unhex(c.groups[0]);
  const kind = Number(c.groups[1]);
  await authenticate(c, m);
  requireEmpty(c);
  const rows = await call(c.deps.db, "api_record", [
    ...signedArgs(c, m),
    a.smallint(kind),
    a.bytea(unhex(c.groups[2])),
  ]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  const r = rows[0];
  return postcard(proto.encodeRecord(record({ ...r, kind, id: unhex(c.groups[2]) })));
}

async function revoke(c: Ctx): Promise<Response> {
  const m = unhex(c.groups[0]);
  await authenticate(c, m);
  requireEmpty(c);
  const rows = await call(c.deps.db, "api_revoke_credential", [...signedArgs(c, m), a.bytea(unhex(c.groups[1]))]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  return empty(204);
}

/** CredentialRole on the wire, as the SQL role number. */
const ROLE: Record<string, number> = { Read: 1, Write: 2, Manage: 3 };

function role(wire: string, kinds: Uint8Array | null): number {
  const r = ROLE[wire];
  // The proto refuses put_kinds without the write role; checked again here.
  if (r === undefined || (kinds !== null && r !== 2)) throw new Refusal("malformed");
  return r;
}

async function grant(c: Ctx): Promise<Response> {
  const m = unhex(c.groups[0]);
  await authenticate(c, m);
  const g = decode(proto.decodeGrant, c.body) as {
    public_key: Uint8Array;
    role: string;
    put_kinds: Uint8Array | null;
    label: Uint8Array;
  };
  const r = role(g.role, g.put_kinds);
  // A curve point, as on create (SQL refuses the weak encodings).
  try {
    await importCredentialKey(g.public_key);
  } catch (e) {
    if (e instanceof BadKey) throw new Refusal("malformed");
    throw e;
  }
  const rows = await call(c.deps.db, "api_grant_credential", [
    ...signedArgs(c, m),
    a.bytea(g.public_key),
    a.smallint(r),
    a.bytea(g.put_kinds),
    a.bytea(g.label),
  ]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  return empty(204);
}

async function setRole(c: Ctx): Promise<Response> {
  const m = unhex(c.groups[0]);
  await authenticate(c, m);
  const s = decode(proto.decodeSetRole, c.body) as { role: string; put_kinds: Uint8Array | null };
  const r = role(s.role, s.put_kinds);
  const rows = await call(c.deps.db, "api_set_credential_role", [
    ...signedArgs(c, m),
    a.bytea(unhex(c.groups[1])),
    a.smallint(r),
    a.bytea(s.put_kinds),
  ]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  return empty(204);
}

/** PUT /v1/mailboxes/{m}/locator (manager, spec D.4). */
async function setLocator(c: Ctx): Promise<Response> {
  const m = unhex(c.groups[0]);
  await authenticate(c, m);
  const s = decode(proto.decodeSetLocator, c.body) as { locator: Uint8Array };
  const rows = await call(c.deps.db, "api_set_locator", [...signedArgs(c, m), a.bytea(s.locator)]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  return empty(204);
}

/**
 * POST /v1/locate: unsigned (a new device holds only its Emergency Kit). The
 * locator travels in the body, never in a URL a log keeps. SQL counts every
 * call on the IP key: the minute bucket shared with create, enroll and
 * rendezvous, and an hour bucket of its own. 200 lists up to 8 mailboxes,
 * oldest registration first.
 */
async function locate(c: Ctx): Promise<Response> {
  const s = decode(proto.decodeLocateRequest, c.body) as { locator: Uint8Array };
  const rows = await call(c.deps.db, "locate", [a.bytea(s.locator), a.bytea(await c.ipKey())]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  return postcard(proto.encodeLocated({ mailbox_ids: rows.map((r) => r.mailbox_id) }));
}

/**
 * DELETE /v1/mailboxes/{m}: the owner deletes its child mailbox at any time;
 * the creator abandons a fresh account mailbox without a live child (spec
 * D.5, sharing spec 13.8).
 */
async function deleteMailbox(c: Ctx): Promise<Response> {
  const m = unhex(c.groups[0]);
  await authenticate(c, m);
  requireEmpty(c);
  const rows = await call(c.deps.db, "api_delete_mailbox", signedArgs(c, m));
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  return empty(204);
}

/** ChildKind on the wire, as the SQL mailbox kind. */
const CHILD_KIND: Record<string, number> = { Shared: 2, Contact: 3 };

/**
 * POST /v1/mailboxes/{m}/children: a manager of an account mailbox creates a
 * shared or contact child owned by a fresh key (sharing spec 13.3). The
 * owner key is imported first (a curve point), as on create and grant.
 */
async function createChild(c: Ctx): Promise<Response> {
  const m = unhex(c.groups[0]);
  await authenticate(c, m);
  const b = decode(proto.decodeCreateChild, c.body) as {
    kind: string;
    owner_public_key: Uint8Array;
    label: Uint8Array;
  };
  const kind = CHILD_KIND[b.kind];
  if (kind === undefined) throw new Refusal("malformed");
  try {
    await importCredentialKey(b.owner_public_key);
  } catch (e) {
    if (e instanceof BadKey) throw new Refusal("malformed");
    throw e;
  }
  const rows = await call(c.deps.db, "api_create_child", [
    ...signedArgs(c, m),
    a.smallint(kind),
    a.bytea(b.owner_public_key),
    a.bytea(b.label),
  ]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  const r = rows[0];
  return postcard(
    proto.encodeCreated({ mailbox_id: r.mailbox_id, incarnation: r.incarnation, wake_topic: r.wake_topic }),
  );
}

/**
 * POST /v1/mailboxes/{m}/org-invites: a manager of an org mailbox mints a
 * one-use invite of plan managed for a member's own account mailbox. The
 * body's uses and ttl are checked by the decoder and again by SQL; the
 * token is answered once and never logged.
 */
async function createOrgInvite(c: Ctx): Promise<Response> {
  const m = unhex(c.groups[0]);
  await authenticate(c, m);
  const b = decode(proto.decodeCreateOrgInvite, c.body) as { uses: number; ttl_hours: number };
  const rows = await call(c.deps.db, "api_org_invite", [
    ...signedArgs(c, m),
    a.smallint(b.uses),
    a.smallint(b.ttl_hours),
  ]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  return postcard(proto.encodeOrgInviteCreated({ token: rows[0].token }));
}

// ------------------------------------------------- organisation SSO (E5a)
//
// JSON bodies and answers (enterprise spec 7.6: JSON for administration),
// signed like every route; errors stay postcard ErrorBodys.

function json(status: number, v: unknown): Response {
  return new Response(JSON.stringify(v), {
    status,
    headers: { "content-type": "application/json", ...NO_STORE },
  });
}

function jsonBody(c: Ctx): Record<string, unknown> {
  let v: unknown;
  try {
    v = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(c.body));
  } catch {
    throw new Refusal("malformed");
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) throw new Refusal("malformed");
  return v as Record<string, unknown>;
}

function b64(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s);
}

function unb64(v: unknown, max: number): Uint8Array {
  if (typeof v !== "string" || v.length === 0 || v.length > Math.ceil(max / 3) * 4) throw new Refusal("malformed");
  try {
    return Uint8Array.from(atob(v), (ch) => ch.charCodeAt(0));
  } catch {
    throw new Refusal("malformed");
  }
}

function text(v: unknown, max: number): string {
  if (typeof v !== "string" || v.length > max) throw new Refusal("malformed");
  return v;
}

/** Largest signed configuration blob (onepass-mailbox SSO_BLOB_MAX). */
export const SSO_BLOB_MAX = 64 << 10;
/** Body cap of PUT org-sso: the base64 blob and the fields. */
const SSO_BODY = 96 << 10;

/** GET /v1/mailboxes/{m}/org-sso: the signed blob and the gate's fields. */
async function orgSsoGet(c: Ctx): Promise<Response> {
  const m = unhex(c.groups[0]);
  await authenticate(c, m);
  requireEmpty(c);
  const rows = await call(c.deps.db, "api_org_sso_get", signedArgs(c, m));
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  const r = rows[0];
  return json(200, {
    signed: b64(r.signed as Uint8Array),
    provider: r.provider,
    tenant: r.tenant,
    issuer: r.issuer,
    client_id: r.client_id,
    domains: r.domains,
    session_hours: r.session_hours,
  });
}

/** PUT /v1/mailboxes/{m}/org-sso (manager): the shapes are SQL's to check. */
async function orgSsoSet(c: Ctx): Promise<Response> {
  const m = unhex(c.groups[0]);
  await authenticate(c, m);
  const b = jsonBody(c);
  const signed = unb64(b.signed, SSO_BLOB_MAX);
  if (signed.length > SSO_BLOB_MAX) throw new Refusal("too_large");
  const domains = b.domains;
  if (!Array.isArray(domains) || domains.length > 16) throw new Refusal("malformed");
  const hours = b.session_hours;
  if (typeof hours !== "number" || !Number.isInteger(hours) || hours < 0 || hours > 168) {
    throw new Refusal("malformed");
  }
  const rows = await call(c.deps.db, "api_org_sso_set", [
    ...signedArgs(c, m),
    a.bytea(signed),
    a.text(text(b.provider, 16)),
    a.text(text(b.tenant ?? "", 64)),
    a.text(text(b.issuer, 256)),
    a.text(text(b.client_id, 256)),
    a.textArray(domains.map((d) => text(d, 253))),
    a.smallint(hours),
  ]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  return empty(204);
}

/**
 * POST /v1/mailboxes/{m}/org-sso/session: {id_token, challenge}. The token
 * is checked against the org's row (org_sso_lookup) with the nonce bound to
 * this credential and the client's challenge, then the session opens.
 */
async function orgSsoSession(c: Ctx): Promise<Response> {
  const m = unhex(c.groups[0]);
  await authenticate(c, m);
  const b = jsonBody(c);
  const token = text(b.id_token, 8 << 10);
  const challenge = unb64(b.challenge, 16);
  if (challenge.length !== 16) throw new Refusal("malformed");
  const credential = c.checked!.params.keyid;
  const found = await call(c.deps.db, "org_sso_lookup", [a.bytea(m), a.bytea(credential)]);
  const row = found[0] as unknown as SsoRow | undefined;
  if (!row || row.session_hours === 0) throw new Refusal("forbidden");
  const nonce = await sessionNonce(credential, challenge);
  const who = await verifyWithIssuer(c.deps.jwks!, token, row, nonce, c.deps.now());
  const rows = await call(c.deps.db, "api_org_sso_session", [
    ...signedArgs(c, m),
    a.text(who.subject.slice(0, 255)),
    a.text(who.email),
  ]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  const end = rows[0].expires_at;
  const secs = end instanceof Date ? Math.floor(end.getTime() / 1000) : Math.floor(Date.parse(String(end)) / 1000);
  return json(200, { expires_at: secs });
}

/** PUT /v1/mailboxes/{m}/org-sso/gate/{c} (manager): {gated}. */
async function orgSsoGate(c: Ctx): Promise<Response> {
  const m = unhex(c.groups[0]);
  await authenticate(c, m);
  const b = jsonBody(c);
  if (typeof b.gated !== "boolean") throw new Refusal("malformed");
  const rows = await call(c.deps.db, "api_org_sso_gate", [
    ...signedArgs(c, m),
    a.bytea(unhex(c.groups[1])),
    a.boolean(b.gated),
  ]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  return empty(204);
}

const PUSH_KIND: Record<string, number> = { None: 0, Fcm: 1, Apns: 2, UnifiedPush: 3 };

async function setPush(c: Ctx): Promise<Response> {
  const m = unhex(c.groups[0]);
  await authenticate(c, m);
  const p = decode(proto.decodeSetPush, c.body) as { kind: string; token: Uint8Array };
  const kind = PUSH_KIND[p.kind];
  if (kind === undefined) throw new Refusal("malformed");
  const rows = await call(c.deps.db, "api_set_push", [...signedArgs(c, m), a.smallint(kind), a.bytea(p.token)]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  return empty(204);
}

/** Per-device target of a credential shared by several devices (sharing spec 13.7). */
async function setPushTarget(c: Ctx): Promise<Response> {
  const m = unhex(c.groups[0]);
  await authenticate(c, m);
  const p = decode(proto.decodeSetPush, c.body) as { kind: string; token: Uint8Array };
  const kind = PUSH_KIND[p.kind];
  if (kind === undefined) throw new Refusal("malformed");
  const rows = await call(c.deps.db, "api_set_push_target", [
    ...signedArgs(c, m),
    a.bytea(unhex(c.groups[1])),
    a.smallint(kind),
    a.bytea(p.token),
  ]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  return empty(204);
}

type WireBody = { Inline: Uint8Array } | { Blob: { sha256: Uint8Array; size: number } };
type WireOp = {
  kind: number;
  id: Uint8Array;
  version: bigint;
  op: "Delete" | { Put: { expected: bigint | null; body: WireBody } };
};

async function commit(c: Ctx): Promise<Response> {
  const m = unhex(c.groups[0]);
  await authenticate(c, m);
  const req = decode(proto.decodeCommit, c.body) as { ops: WireOp[] };
  const kinds: number[] = [];
  const ids: Uint8Array[] = [];
  const versions: bigint[] = [];
  const ops: number[] = [];
  const expected: (bigint | null)[] = [];
  const data: (Uint8Array | null)[] = [];
  const shas: (Uint8Array | null)[] = [];
  const sizes: (number | null)[] = [];
  for (const o of req.ops) {
    kinds.push(o.kind);
    ids.push(o.id);
    versions.push(o.version);
    if (o.op === "Delete") {
      ops.push(2);
      expected.push(null);
      data.push(null);
      shas.push(null);
      sizes.push(null);
    } else {
      const put = o.op.Put;
      ops.push(1);
      expected.push(put.expected);
      if ("Inline" in put.body) {
        data.push(put.body.Inline);
        shas.push(null);
        sizes.push(put.body.Inline.length);
      } else {
        data.push(null);
        shas.push(put.body.Blob.sha256);
        sizes.push(put.body.Blob.size);
      }
    }
  }
  const rows = await call(c.deps.db, "api_commit", [
    ...signedArgs(c, m),
    a.smallintArray(kinds),
    a.byteaArray(ids),
    a.bigintArray(versions),
    a.smallintArray(ops),
    a.bigintArray(expected),
    a.byteaArray(data),
    a.byteaArray(shas),
    a.integerArray(sizes),
  ]);
  if (rows[0]?.status === "conflict") {
    const current = rows.map((r) => ({
      kind: r.kind as number,
      id: r.id as Uint8Array,
      server: r.seq === null || r.seq === undefined ? null : record(r),
    }));
    return postcard(proto.encodeCommitResponse({ Conflict: { current } }), 409);
  }
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  if (rows.length !== req.ops.length) {
    // Only a SQL bug gets here, after the batch committed: say so in the log.
    console.error("mailbox: commit applied but answered", rows.length, "rows for", req.ops.length, "operations");
    throw new Refusal("retry");
  }
  return postcard(proto.encodeCommitResponse({ Applied: { seqs: rows.map((r) => (r.seq ?? null) as bigint | null) } }));
}

/** An object name SQL returned, checked to be this mailbox's and this hash's. */
function objectName(m: Uint8Array, sha: Uint8Array, name: unknown): string {
  if (typeof name !== "string" || !new RegExp(`^${hex(m)}/${hex(sha)}\\.[1-9][0-9]{0,18}$`).test(name)) {
    throw new Refusal("retry");
  }
  return name;
}

async function blobUploads(c: Ctx): Promise<Response> {
  const m = unhex(c.groups[0]);
  await authenticate(c, m);
  const ann = decode(proto.decodeBlobAnnounce, c.body) as { blobs: [Uint8Array, number][] };
  const rows = await call(c.deps.db, "api_blob_announce", [
    ...signedArgs(c, m),
    a.byteaArray(ann.blobs.map((b) => b[0])),
    a.integerArray(ann.blobs.map((b) => b[1])),
  ]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  const asked = new Set(ann.blobs.map((b) => hex(b[0])));
  const wanted: { sha: Uint8Array; name: string | null }[] = [];
  for (const r of rows) {
    const sha = r.sha256 as Uint8Array;
    if (!(sha instanceof Uint8Array) || !asked.delete(hex(sha))) throw new Refusal("retry");
    const name = objectName(m, sha, r.object_name);
    wanted.push({ sha, name: r.needs_upload === true ? name : null });
  }
  if (asked.size !== 0) throw new Refusal("retry");
  // Up to 1 000 URLs: SIGN_PARALLEL Storage calls at a time, not one by one.
  const urls: [Uint8Array, string | null][] = await mapBounded(
    wanted,
    SIGN_PARALLEL,
    async (w) => [w.sha, w.name === null ? null : await c.deps.signer.upload(w.name)],
  );
  urls.sort((x, y) => compare(x[0], y[0]));
  return postcard(proto.encodeBlobUrls({ urls }));
}

async function blobDownloads(c: Ctx): Promise<Response> {
  const m = unhex(c.groups[0]);
  await authenticate(c, m);
  const look = decode(proto.decodeBlobLookup, c.body) as { blobs: Uint8Array[] };
  const rows = await call(c.deps.db, "api_blob_lookup", [...signedArgs(c, m), a.byteaArray(look.blobs)]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  const found = new Map<string, string>();
  for (const r of rows) {
    if (r.sha256 === null || r.sha256 === undefined) continue;
    const sha = r.sha256 as Uint8Array;
    found.set(hex(sha), objectName(m, sha, r.object_name));
  }
  const urls: [Uint8Array, string | null][] = await mapBounded(look.blobs, SIGN_PARALLEL, async (sha) => {
    const name = found.get(hex(sha));
    return [sha, name === undefined ? null : await c.deps.signer.download(name)];
  });
  return postcard(proto.encodeBlobUrls({ urls }));
}

async function create(c: Ctx): Promise<Response> {
  const body = decode(proto.decodeCreate, c.body) as {
    public_key: Uint8Array;
    invite: Uint8Array | null;
    label: Uint8Array;
  };
  try {
    await importCredentialKey(body.public_key);
  } catch (e) {
    if (e instanceof BadKey) throw new Refusal("malformed");
    throw e;
  }
  await verifySignature(c.checked!, body.public_key);
  const p = c.checked!.params;
  const rows = await call(c.deps.db, "api_create_mailbox", [
    a.bytea(body.public_key),
    a.bytea(p.nonce),
    a.timestamptz(new Date(Number(p.created) * 1000)),
    a.bytea(body.invite),
    a.bytea(body.label),
    a.bytea(await c.ipKey()),
    a.boolean(c.deps.openSignup),
  ]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  const r = rows[0];
  return postcard(
    proto.encodeCreated({ mailbox_id: r.mailbox_id, incarnation: r.incarnation, wake_topic: r.wake_topic }),
  );
}

interface WireTicket {
  version: number;
  mailbox_url: string;
  mailbox_id: Uint8Array;
  new_credential_pub: Uint8Array;
  expires_at: bigint;
  nonce: Uint8Array;
}

async function enroll(c: Ctx): Promise<Response> {
  const m = unhex(c.groups[0]);
  const e = decode(proto.decodeEnroll, c.body) as {
    ticket: { ticket: WireTicket; approver_credential: Uint8Array; sig: Uint8Array };
    label: Uint8Array;
  };
  const t = e.ticket.ticket;
  const key = t.new_credential_pub;
  try {
    await importCredentialKey(key);
  } catch (err) {
    if (err instanceof BadKey) throw new Refusal("malformed");
    throw err;
  }
  // The request is signed by the key the ticket lets in.
  await verifySignature(c.checked!, key);
  if (!same(t.mailbox_id, m)) throw new Refusal("malformed");
  // The deadline is SQL's to judge (expired: stale_request; more than 900 s
  // ahead: malformed); here it only has to be a time a Date can hold.
  const expires = BigInt(t.expires_at);
  if (expires < 0n || expires > BigInt(c.nowSecs) + 86_400n) throw new Refusal("malformed");

  const approverKey = await lookupKey(c.deps.db, c.ipKey, m, e.ticket.approver_credential);
  if (!(await edVerify(approverKey, proto.ticketSignedBytes(t), e.ticket.sig))) throw new Refusal("bad_signature");

  const p = c.checked!.params;
  const rows = await call(c.deps.db, "api_enroll", [
    a.bytea(key),
    a.bytea(p.nonce),
    a.timestamptz(new Date(Number(p.created) * 1000)),
    a.bytea(m),
    a.bytea(e.ticket.approver_credential),
    a.bytea(proto.ticketHash(e.ticket)),
    a.timestamptz(new Date(Number(expires) * 1000)),
    a.bytea(e.label),
    a.bytea(await c.ipKey()),
  ]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  return empty(204);
}

function config(c: Ctx): Promise<Response> {
  const { realtimeUrl, publishableKey, openSignup } = c.deps;
  if (!realtimeUrl || !publishableKey) throw new Refusal("retry");
  return Promise.resolve(postcard(proto.encodeConfig({
    realtime_url: realtimeUrl,
    publishable_key: publishableKey,
    open_signup: openSignup,
  })));
}

/** Seconds GET /v1/offer is cached, by the function and by the client (Cache-Control). */
export const OFFER_MAX_AGE = 60;

/** The last answer of offer_config, and the read in flight (one per isolate at a time). */
interface OfferCache {
  value?: boolean;
  /** Milliseconds since the epoch when `value` was read. */
  at?: number;
  pending?: Promise<boolean>;
}

/**
 * GET /v1/offer (OP-44): `{"proEnabled":bool}`, whether App Store builds of
 * the apps show the paid offer. No session, no signature: the answer is the
 * same for everyone. JSON, not postcard, so the apps read it without the
 * core. The database is read at most once per OFFER_MAX_AGE per isolate; a
 * failed read is not cached and answers 503 retry (the apps then keep the
 * offer off). Switched by the row pro_enabled of onepass_mailbox.app_config
 * (migration 20261205120000).
 */
async function offer(c: Ctx): Promise<Response> {
  const cache = c.offer;
  const now = c.deps.now();
  let enabled: boolean;
  if (cache.value !== undefined && cache.at !== undefined && now - cache.at < OFFER_MAX_AGE * 1000) {
    enabled = cache.value;
  } else {
    cache.pending ??= (async () => {
      try {
        const rows = await call(c.deps.db, "offer_config", []);
        const refused = inBand(rows[0]);
        if (refused) throw refused;
        const value = rows[0].pro_enabled === true;
        cache.value = value;
        cache.at = c.deps.now();
        return value;
      } finally {
        cache.pending = undefined;
      }
    })();
    enabled = await cache.pending;
  }
  return new Response(JSON.stringify({ proEnabled: enabled }), {
    status: 200,
    headers: { "content-type": "application/json", "cache-control": `public, max-age=${OFFER_MAX_AGE}` },
  });
}

function rdvArgs(c: Ctx): Arg[] {
  return [a.bytea(unhex(c.groups[0])), a.smallint(Number(c.groups[1])), a.integer(Number(c.groups[2]))];
}

async function rdvPut(c: Ctx): Promise<Response> {
  const ipk = await c.ipKey();
  const rows = await call(c.deps.db, "rdv_put", [...rdvArgs(c), a.bytea(c.body), a.bytea(ipk)]);
  if (rows[0]?.status === "conflict") return empty(409);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  return empty(204);
}

/**
 * Long poll: the IP key counts on the first call only (spec 4.9), then
 * every 500 ms until the frame is there or `wait` seconds have passed.
 */
async function rdvGet(c: Ctx): Promise<Response> {
  requireEmpty(c);
  let wait = 0;
  if (c.query !== "") {
    const w = /^wait=(0|[1-9][0-9]?)$/.exec(c.query);
    if (!w || Number(w[1]) > proto.RDV_WAIT_MAX) throw new Refusal("malformed");
    wait = Number(w[1]);
  }
  const deadline = c.deps.now() + wait * 1000;
  let ipk: Uint8Array | null = await c.ipKey();
  for (;;) {
    const rows = await call(c.deps.db, "rdv_get", [...rdvArgs(c), a.bytea(ipk)]);
    ipk = null;
    const refused = inBand(rows[0]);
    if (refused) throw refused;
    const data = rows[0].data;
    if (data instanceof Uint8Array) {
      return new Response(data as BodyInit, {
        status: 200,
        headers: { "content-type": "application/octet-stream", ...NO_STORE },
      });
    }
    if (c.deps.now() + RDV_POLL_MS > deadline) return empty(204);
    await c.deps.sleep(RDV_POLL_MS);
  }
}

async function rdvClose(c: Ctx): Promise<Response> {
  requireEmpty(c);
  const ipk = await c.ipKey();
  const rows = await call(c.deps.db, "rdv_close", [a.bytea(unhex(c.groups[0])), a.bytea(ipk)]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  return empty(204);
}

// ------------------------------------------------------------- invite drops

/** Largest slot of an invite drop (sharing spec 13.9). */
export const DROP_MAX = 64 * 1024;

function dropArgs(c: Ctx): Arg[] {
  return [a.bytea(unhex(c.groups[0])), a.smallint(Number(c.groups[1]))];
}

async function dropPut(c: Ctx): Promise<Response> {
  const ipk = await c.ipKey();
  const rows = await call(c.deps.db, "drop_put", [...dropArgs(c), a.bytea(c.body), a.bytea(ipk)]);
  if (rows[0]?.status === "conflict") return empty(409);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  return empty(204);
}

/** 200 with the slot's bytes, 204 when there is nothing to read (never written, expired or deleted). */
async function dropGet(c: Ctx): Promise<Response> {
  requireEmpty(c);
  const ipk = await c.ipKey();
  const rows = await call(c.deps.db, "drop_get", [...dropArgs(c), a.bytea(ipk)]);
  if (rows[0]?.status === "not_found") return empty(204);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  const data = rows[0].data;
  if (!(data instanceof Uint8Array)) throw new Refusal("retry");
  return new Response(data as BodyInit, {
    status: 200,
    headers: { "content-type": "application/octet-stream", ...NO_STORE },
  });
}

async function dropDelete(c: Ctx): Promise<Response> {
  requireEmpty(c);
  const ipk = await c.ipKey();
  const rows = await call(c.deps.db, "drop_delete", [a.bytea(unhex(c.groups[0])), a.bytea(ipk)]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  return empty(204);
}

// ------------------------------------------------------- temporary share links

/** Largest sealed link (OP-40, spec 2026-12-04). */
export const LINK_MAX = 16 * 1024;
/** PUT body header: owner hash (32), ttl seconds (u32 BE), open limit (u8). */
export const LINK_HEADER = 37;
/** Status body: opens (u8), open limit (u8), expires_at (i64 BE, unix seconds), state (u8). */
export const LINK_STATES = ["active", "expired", "used_up", "revoked"] as const;

function linkId(c: Ctx): Arg {
  return a.bytea(unhex(c.groups[0]));
}

/** An owner token body: exactly 32 bytes. */
function ownerToken(c: Ctx): Uint8Array {
  if (c.body.length !== 32) throw new Refusal("malformed");
  return c.body;
}

async function linkPut(c: Ctx): Promise<Response> {
  if (c.body.length <= LINK_HEADER) throw new Refusal("malformed");
  const view = new DataView(c.body.buffer, c.body.byteOffset, c.body.byteLength);
  const ownerHash = c.body.slice(0, 32);
  const ttl = view.getUint32(32);
  const maxOpens = view.getUint8(36);
  const data = c.body.slice(LINK_HEADER);
  if (ttl > 0x7fffffff) throw new Refusal("malformed");
  const ipk = await c.ipKey();
  const rows = await call(c.deps.db, "link_put", [
    linkId(c),
    a.bytea(ownerHash),
    a.bytea(data),
    a.integer(ttl),
    a.smallint(maxOpens),
    a.bytea(ipk),
  ]);
  if (rows[0]?.status === "conflict") return empty(409);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  return empty(204);
}

/** 200 with the sealed bytes (opens and limit in headers); 404 once the link is dead. */
async function linkOpen(c: Ctx): Promise<Response> {
  requireEmpty(c);
  const ipk = await c.ipKey();
  const rows = await call(c.deps.db, "link_open", [linkId(c), a.bytea(ipk)]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  const data = rows[0].data;
  if (!(data instanceof Uint8Array)) throw new Refusal("retry");
  return new Response(data as BodyInit, {
    status: 200,
    headers: {
      "content-type": "application/octet-stream",
      "x-onepass-opens": String(rows[0].opens),
      "x-onepass-max-opens": String(rows[0].max_opens),
      ...NO_STORE,
    },
  });
}

async function linkStatus(c: Ctx): Promise<Response> {
  const token = ownerToken(c);
  const ipk = await c.ipKey();
  const rows = await call(c.deps.db, "link_status", [linkId(c), a.bytea(token), a.bytea(ipk)]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  const row = rows[0];
  const state = LINK_STATES.indexOf(row.state as (typeof LINK_STATES)[number]);
  const expires = row.expires_at instanceof Date ? row.expires_at.getTime() : NaN;
  if (state < 0 || !Number.isFinite(expires)) throw new Refusal("retry");
  const out = new Uint8Array(11);
  const view = new DataView(out.buffer);
  view.setUint8(0, Number(row.opens));
  view.setUint8(1, Number(row.max_opens));
  view.setBigInt64(2, BigInt(Math.floor(expires / 1000)));
  view.setUint8(10, state);
  return new Response(out as BodyInit, {
    status: 200,
    headers: { "content-type": "application/octet-stream", ...NO_STORE },
  });
}

async function linkRevoke(c: Ctx): Promise<Response> {
  const token = ownerToken(c);
  const ipk = await c.ipKey();
  const rows = await call(c.deps.db, "link_revoke", [linkId(c), a.bytea(token), a.bytea(ipk)]);
  const refused = inBand(rows[0]);
  if (refused) throw refused;
  return empty(204);
}

const MAX = proto.COMMIT_BODY_MAX;
/** No body at all: every GET and DELETE. */
const NONE = 0;
/**
 * BlobAnnounce or BlobLookup of 1 000 blobs (PAGE_MAX_RECORDS): at most 32
 * bytes of hash and a 5 byte size each, under 40 000 bytes.
 */
const BLOB_BODY = 64 << 10;
const KIND = "(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]?)";
const N = "(0|[1-9][0-9]{0,3})";

const ROUTES: Route[] = [
  { method: "GET", re: /^\/v1\/config$/, auth: "none", query: "none", maxBody: NONE, run: config },
  { method: "GET", re: /^\/v1\/offer$/, auth: "none", query: "none", maxBody: NONE, run: offer },
  { method: "POST", re: /^\/v1\/mailboxes$/, auth: "body_key", query: "none", maxBody: SMALL_BODY, run: create },
  { method: "GET", re: new RegExp(`^${MB}$`), auth: "signed", query: "none", maxBody: NONE, run: info },
  { method: "DELETE", re: new RegExp(`^${MB}$`), auth: "signed", query: "none", maxBody: NONE, run: deleteMailbox },
  {
    method: "POST",
    re: new RegExp(`^${MB}/children$`),
    auth: "signed",
    query: "none",
    maxBody: SMALL_BODY,
    run: createChild,
  },
  {
    method: "POST",
    re: new RegExp(`^${MB}/org-invites$`),
    auth: "signed",
    query: "none",
    maxBody: SMALL_BODY,
    run: createOrgInvite,
  },
  { method: "GET", re: new RegExp(`^${MB}/org-sso$`), auth: "signed", query: "none", maxBody: NONE, run: orgSsoGet },
  {
    method: "PUT",
    re: new RegExp(`^${MB}/org-sso$`),
    auth: "signed",
    query: "none",
    maxBody: SSO_BODY,
    run: orgSsoSet,
  },
  {
    method: "POST",
    re: new RegExp(`^${MB}/org-sso/session$`),
    auth: "signed",
    query: "none",
    maxBody: SMALL_BODY,
    run: orgSsoSession,
  },
  {
    method: "PUT",
    re: new RegExp(`^${MB}/org-sso/gate/${H}$`),
    auth: "signed",
    query: "none",
    maxBody: SMALL_BODY,
    run: orgSsoGate,
  },
  {
    method: "PUT",
    re: new RegExp(`^${MB}/locator$`),
    auth: "signed",
    query: "none",
    maxBody: SMALL_BODY,
    run: setLocator,
  },
  { method: "POST", re: /^\/v1\/locate$/, auth: "none", query: "none", maxBody: 64, run: locate },
  {
    method: "POST",
    re: new RegExp(`^${MB}/credentials$`),
    auth: "body_key",
    query: "none",
    maxBody: SMALL_BODY,
    run: enroll,
  },
  {
    method: "DELETE",
    re: new RegExp(`^${MB}/credentials/${H}$`),
    auth: "signed",
    query: "none",
    maxBody: NONE,
    run: revoke,
  },
  {
    method: "PUT",
    re: new RegExp(`^${MB}/credentials/${H}/role$`),
    auth: "signed",
    query: "none",
    maxBody: SMALL_BODY,
    run: setRole,
  },
  { method: "POST", re: new RegExp(`^${MB}/grants$`), auth: "signed", query: "none", maxBody: SMALL_BODY, run: grant },
  { method: "PUT", re: new RegExp(`^${MB}/push$`), auth: "signed", query: "none", maxBody: SMALL_BODY, run: setPush },
  {
    method: "PUT",
    re: new RegExp(`^${MB}/push-targets/${H}$`),
    auth: "signed",
    query: "none",
    maxBody: SMALL_BODY,
    run: setPushTarget,
  },
  { method: "GET", re: new RegExp(`^${MB}/changes$`), auth: "signed", query: "changes", maxBody: NONE, run: changes },
  { method: "POST", re: new RegExp(`^${MB}/commit$`), auth: "signed", query: "none", maxBody: MAX, run: commit },
  {
    method: "GET",
    re: new RegExp(`^${MB}/records/${KIND}/${H}$`),
    auth: "signed",
    query: "none",
    maxBody: NONE,
    run: recordRoute,
  },
  {
    method: "POST",
    re: new RegExp(`^${MB}/blobs/uploads$`),
    auth: "signed",
    query: "none",
    maxBody: BLOB_BODY,
    run: blobUploads,
  },
  {
    method: "POST",
    re: new RegExp(`^${MB}/blobs/downloads$`),
    auth: "signed",
    query: "none",
    maxBody: BLOB_BODY,
    run: blobDownloads,
  },
  {
    method: "PUT",
    re: new RegExp(`^/v1/rendezvous/${H}/([01])/${N}$`),
    auth: "none",
    query: "none",
    maxBody: proto.RDV_FRAME_MAX,
    run: rdvPut,
  },
  {
    method: "GET",
    re: new RegExp(`^/v1/rendezvous/${H}/([01])/${N}$`),
    auth: "none",
    query: "wait",
    maxBody: NONE,
    run: rdvGet,
  },
  {
    method: "DELETE",
    re: new RegExp(`^/v1/rendezvous/${H}$`),
    auth: "none",
    query: "none",
    maxBody: NONE,
    run: rdvClose,
  },
  {
    method: "PUT",
    re: new RegExp(`^/v1/drops/${H}/([0-3])$`),
    auth: "none",
    query: "none",
    maxBody: DROP_MAX,
    run: dropPut,
  },
  {
    method: "GET",
    re: new RegExp(`^/v1/drops/${H}/([0-3])$`),
    auth: "none",
    query: "none",
    maxBody: NONE,
    run: dropGet,
  },
  {
    method: "DELETE",
    re: new RegExp(`^/v1/drops/${H}$`),
    auth: "none",
    query: "none",
    maxBody: NONE,
    run: dropDelete,
  },
  {
    method: "PUT",
    re: new RegExp(`^/v1/links/${H}$`),
    auth: "none",
    query: "none",
    maxBody: LINK_HEADER + LINK_MAX,
    run: linkPut,
  },
  {
    method: "POST",
    re: new RegExp(`^/v1/links/${H}/open$`),
    auth: "none",
    query: "none",
    maxBody: NONE,
    run: linkOpen,
  },
  {
    method: "POST",
    re: new RegExp(`^/v1/links/${H}/status$`),
    auth: "none",
    query: "none",
    maxBody: 32,
    run: linkStatus,
  },
  {
    method: "POST",
    re: new RegExp(`^/v1/links/${H}/revoke$`),
    auth: "none",
    query: "none",
    maxBody: 32,
    run: linkRevoke,
  },
];

function match(method: string, path: string): { route: Route; groups: string[] } | null {
  for (const route of ROUTES) {
    if (route.method !== method) continue;
    const m = route.re.exec(path);
    if (m) {
      // Frame numbers are below 4096.
      if (route.run === rdvPut || route.run === rdvGet) {
        if (Number(m[3]) > 4095) return null;
      }
      return { route, groups: m.slice(1) };
    }
  }
  return null;
}

/** The request handler. */
export function handler(given: Deps): (req: Request) => Promise<Response> {
  const deps: Deps = given.jwks ? given : { ...given, jwks: new JwksCache((u, i) => fetch(u, i)) };
  const keyer = ipKeyer(deps.ipSecret);
  const offerCache: OfferCache = {};
  return async (req) => {
    try {
      const url = new URL(req.url);
      if (!url.pathname.startsWith(PREFIX + "/")) throw new Refusal("no_route");
      const path = url.pathname.slice(PREFIX.length);
      const found = match(req.method, path);
      if (!found) throw new Refusal("no_route");
      const { route, groups } = found;
      const query = url.search.startsWith("?") ? url.search.slice(1) : url.search;
      if (route.query === "none" && url.search !== "") throw new Refusal("malformed");
      checkLength(req, route.maxBody);
      const nowSecs = Math.floor(deps.now() / 1000);
      // @onepass-target: the path after the function's prefix, then `?` and
      // the query when there is one (spec 4.7).
      const target = path + url.search;
      const address = clientAddress(req.headers, deps.ipSource);
      let key: Promise<Uint8Array> | null = null;
      const ipKey = () => (key ??= keyer(deps.now(), address));
      // A signed route of large bodies (the path names the mailbox): headers,
      // skew, the per-IP gate and the key lookup before the body is read.
      let head: ReturnType<typeof checkHeaders> | undefined;
      let early: Uint8Array | undefined;
      if (route.auth === "signed" && route.maxBody > SMALL_BODY) {
        head = checkHeaders(req.headers, nowSecs);
        early = await lookupKey(deps.db, ipKey, unhex(groups[0]), head.params.keyid);
      }
      const body = await readBody(req, route.maxBody);
      const ctx: Ctx = { deps, req, target, query, groups, body, ipKey, nowSecs, key: early, offer: offerCache };
      if (head) {
        ctx.checked = checkBody(req.method, target, head, body);
      } else if (route.auth !== "none") {
        ctx.checked = checkRequest(req.method, target, req.headers, body, nowSecs);
      }
      return await route.run(ctx);
    } catch (e) {
      if (e instanceof Refusal) return errorResponse(e);
      console.error(
        "mailbox: unexpected failure",
        e instanceof Error ? `${e.name}: ${e.message}`.slice(0, 200) : typeof e,
      );
      return errorResponse(new Refusal("retry"));
    }
  };
}
