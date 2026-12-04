// Organisation SSO, server side (Cléon Business E5a, spec
// docs/superpowers/specs/2026-12-04-business-e2-sso-design.md 3.5).
//
// The edge function opens a member's SSO session once it verified an OIDC
// ID token against the org's configuration: the same rules as the client's
// `verify_id_token` (core/onepass-core/src/org/oidc.rs), so a token the app
// accepts is a token the server accepts. SSO proves membership; nothing
// here touches a vault key.
//
// The signing keys come from the issuer's discovery document, https only,
// bounded in size and time, cached per issuer for JWKS_TTL_MS.
import { Refusal } from "./errors.ts";

export const MAX_ID_TOKEN_BYTES = 8 * 1024;
export const MAX_JWKS_BYTES = 64 * 1024;
export const OIDC_SKEW_SECS = 300;
export const FETCH_TIMEOUT_MS = 5000;
export const JWKS_TTL_MS = 10 * 60 * 1000;
/** A forced refresh (unknown key) at most this often per issuer. */
export const JWKS_REFRESH_MS = 60 * 1000;
export const SESSION_PREFIX = "onepass/org-sso-session/v1";
const GOOGLE_ISSUER_BARE = "accounts.google.com";

export interface SsoRow {
  provider: string;
  tenant: string;
  issuer: string;
  client_id: string;
  domains: string[];
  session_hours: number;
}

export interface Identity {
  subject: string;
  email: string;
}

export type Fetch = (input: string, init?: RequestInit) => Promise<Response>;

/** A token that does not check out: one answer for every reason. */
function refused(): Refusal {
  return new Refusal("forbidden");
}

function b64url(s: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw refused();
  const std = s.replaceAll("-", "+").replaceAll("_", "/");
  const bin = atob(std + "=".repeat((4 - (std.length % 4)) % 4));
  return Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
}

export function b64urlEncode(b: Uint8Array): string {
  return btoa(String.fromCharCode(...b)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

type Obj = Record<string, unknown>;

function object(bytes: Uint8Array): Obj {
  let v: unknown;
  try {
    v = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw refused();
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) throw refused();
  return v as Obj;
}

function str(o: Obj, k: string): string | undefined {
  const v = o[k];
  return typeof v === "string" ? v : undefined;
}

function int(o: Obj, k: string): number | undefined {
  const v = o[k];
  return typeof v === "number" && Number.isFinite(v) ? Math.trunc(v) : undefined;
}

function isTrue(o: Obj, k: string): boolean {
  return o[k] === true || o[k] === "true";
}

function allowedEmail(addr: string, domains: string[]): string | null {
  const a = addr.toLowerCase();
  const at = a.lastIndexOf("@");
  if (at <= 0) return null;
  return domains.includes(a.slice(at + 1)) ? a : null;
}

/** base64url (no padding) of SHA-256(prefix || credential id || challenge). */
export async function sessionNonce(credential: Uint8Array, challenge: Uint8Array): Promise<string> {
  const p = new TextEncoder().encode(SESSION_PREFIX);
  const msg = new Uint8Array(p.length + credential.length + challenge.length);
  msg.set(p, 0);
  msg.set(credential, p.length);
  msg.set(challenge, p.length + credential.length);
  return b64urlEncode(new Uint8Array(await crypto.subtle.digest("SHA-256", msg)));
}

async function importKey(jwks: Obj, kid: string, alg: "RS256" | "ES256"): Promise<CryptoKey> {
  const keys = jwks.keys;
  if (!Array.isArray(keys)) throw refused();
  for (const k of keys) {
    if (typeof k !== "object" || k === null) continue;
    const key = k as Obj;
    if (str(key, "kid") !== kid) continue;
    const use = str(key, "use");
    if (use !== undefined && use !== "sig") continue;
    const ka = str(key, "alg");
    if (ka !== undefined && ka !== alg) continue;
    try {
      if (alg === "RS256" && str(key, "kty") === "RSA") {
        const n = str(key, "n");
        const e = str(key, "e");
        if (!n || !e) throw refused();
        const bits = b64url(n).length * 8;
        if (bits < 2048 || bits > 8192) throw refused();
        return await crypto.subtle.importKey(
          "jwk",
          { kty: "RSA", n, e, alg: "RS256", ext: true },
          { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
          false,
          ["verify"],
        );
      }
      if (alg === "ES256" && str(key, "kty") === "EC") {
        if (str(key, "crv") !== "P-256") continue;
        const x = str(key, "x");
        const y = str(key, "y");
        if (!x || !y || b64url(x).length !== 32 || b64url(y).length !== 32) throw refused();
        return await crypto.subtle.importKey(
          "jwk",
          { kty: "EC", crv: "P-256", x, y, ext: true },
          { name: "ECDSA", namedCurve: "P-256" },
          false,
          ["verify"],
        );
      }
    } catch (e) {
      if (e instanceof Refusal) throw e;
      throw refused();
    }
  }
  throw refused();
}

/**
 * The identity in `token` once its signature (a key of `jwks`), issuer,
 * audience, times, nonce and the provider's domain rules check out.
 * Refused (forbidden) otherwise. `at` in seconds since the epoch.
 */
export async function verifyIdToken(
  token: string,
  jwks: Obj,
  row: SsoRow,
  nonce: string,
  at: number,
): Promise<Identity> {
  if (token.length > MAX_ID_TOKEN_BYTES) throw refused();
  const parts = token.split(".");
  if (parts.length !== 3) throw refused();
  const [h, p, s] = parts;
  const header = object(b64url(h));
  if ("crit" in header) throw refused();
  const alg = str(header, "alg");
  if (alg !== "RS256" && alg !== "ES256") throw refused();
  const kid = str(header, "kid");
  if (kid === undefined) throw refused();
  const key = await importKey(jwks, kid, alg);
  const sig = b64url(s);
  if (alg === "ES256" && sig.length !== 64) throw refused();
  const input = new TextEncoder().encode(`${h}.${p}`);
  const params = alg === "RS256" ? { name: "RSASSA-PKCS1-v1_5" } : { name: "ECDSA", hash: "SHA-256" };
  let good = false;
  try {
    good = await crypto.subtle.verify(params, key, sig as BufferSource, input as BufferSource);
  } catch {
    good = false;
  }
  if (!good) throw refused();

  const c = object(b64url(p));
  const iss = str(c, "iss");
  if (!(iss === row.issuer || (row.provider === "google" && iss === GOOGLE_ISSUER_BARE))) throw refused();
  const aud = c.aud;
  const audOk = typeof aud === "string" ? aud === row.client_id : Array.isArray(aud) && aud.includes(row.client_id) &&
    (aud.length === 1 || str(c, "azp") === row.client_id);
  if (!audOk) throw refused();
  const azp = str(c, "azp");
  if (azp !== undefined && azp !== row.client_id) throw refused();
  const exp = int(c, "exp");
  const iat = int(c, "iat");
  if (exp === undefined || iat === undefined) throw refused();
  if (exp + OIDC_SKEW_SECS <= at || iat > at + OIDC_SKEW_SECS) throw refused();
  if (str(c, "nonce") !== nonce) throw refused();
  const subject = str(c, "sub");
  if (!subject) throw refused();

  let email: string | null;
  switch (row.provider) {
    case "google": {
      const hd = str(c, "hd");
      if (hd === undefined || !row.domains.includes(hd) || !isTrue(c, "email_verified")) throw refused();
      email = allowedEmail(str(c, "email") ?? "", row.domains);
      break;
    }
    case "entra": {
      if (!row.tenant || str(c, "tid") !== row.tenant) throw refused();
      const addr = str(c, "preferred_username") ?? str(c, "upn") ?? str(c, "email");
      email = addr === undefined ? null : allowedEmail(addr, row.domains);
      break;
    }
    case "okta":
    case "generic":
      if (!isTrue(c, "email_verified")) throw refused();
      email = allowedEmail(str(c, "email") ?? "", row.domains);
      break;
    default:
      throw refused();
  }
  if (email === null) throw refused();
  return { subject, email };
}

async function boundedJson(f: Fetch, url: string): Promise<Obj> {
  if (!url.startsWith("https://")) throw new Refusal("retry");
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), FETCH_TIMEOUT_MS);
  try {
    const r = await f(url, { redirect: "error", signal: ctl.signal, headers: { accept: "application/json" } });
    if (r.status !== 200 || !r.body) throw new Refusal("retry");
    const reader = r.body.getReader();
    const parts: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > MAX_JWKS_BYTES) {
        await reader.cancel();
        throw new Refusal("retry");
      }
      parts.push(value);
    }
    const all = new Uint8Array(total);
    let off = 0;
    for (const x of parts) {
      all.set(x, off);
      off += x.length;
    }
    try {
      return object(all);
    } catch {
      throw new Refusal("retry");
    }
  } catch (e) {
    if (e instanceof Refusal) throw e;
    throw new Refusal("retry");
  } finally {
    clearTimeout(timer);
  }
}

/** Per-issuer JWKS cache of one isolate. */
export class JwksCache {
  private entries = new Map<string, { at: number; jwks: Obj }>();

  constructor(private readonly fetch: Fetch) {}

  /** The issuer's JWKS, through its discovery document. An IdP down: retry. */
  async get(issuer: string, nowMs: number, fresh = false): Promise<Obj> {
    const hit = this.entries.get(issuer);
    if (hit && nowMs - hit.at < (fresh ? JWKS_REFRESH_MS : JWKS_TTL_MS)) return hit.jwks;
    const discovery = await boundedJson(this.fetch, `${issuer.replace(/\/$/, "")}/.well-known/openid-configuration`);
    const uri = str(discovery, "jwks_uri");
    if (uri === undefined) throw new Refusal("retry");
    const jwks = await boundedJson(this.fetch, uri);
    if (this.entries.size > 256) this.entries.clear();
    this.entries.set(issuer, { at: nowMs, jwks });
    return jwks;
  }
}

/**
 * Verifies with the cached JWKS, then once more with a fresh one when the
 * token's key is unknown (the IdP rotated its keys).
 */
export async function verifyWithIssuer(
  cache: JwksCache,
  token: string,
  row: SsoRow,
  nonce: string,
  nowMs: number,
): Promise<Identity> {
  const at = Math.floor(nowMs / 1000);
  try {
    return await verifyIdToken(token, await cache.get(row.issuer, nowMs), row, nonce, at);
  } catch (e) {
    if (!(e instanceof Refusal) || e.code !== "forbidden") throw e;
    return await verifyIdToken(token, await cache.get(row.issuer, nowMs, true), row, nonce, at);
  }
}
