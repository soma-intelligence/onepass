// Organisation SSO on the edge (sso.ts and the org-sso routes): the token
// rules match core/onepass-core/src/org/oidc.rs, the routes call SQL in the
// order the migration expects, and nothing reaches SQL before the token
// checks out.
import { assert, assertEquals, assertRejects } from "@std/assert";
import * as proto from "./proto.ts";
import { type Code, CODES, Refusal } from "./errors.ts";
import type { Arg, Db, Fn, Row, Tx } from "./db.ts";
import { type Deps, handler } from "./routes.ts";
import { DEFAULT_IP_SOURCE } from "./ip.ts";
import { b64urlEncode, type Fetch, JwksCache, sessionNonce, type SsoRow, verifyIdToken } from "./sso.ts";
import { newKey, signedHeaders, type TestKey, toHex } from "./testutil.ts";

const NOW = 1_796_342_400_000; // ms, 2026-12-04T00:00:00Z
const AT = NOW / 1000;
const M = new Uint8Array(16).fill(0x22);
const MHEX = toHex(M);
const ISSUER = "https://acme.okta.com";

type Answer = (fn: Fn, args: Arg[]) => Row[];

class FakeDb implements Db {
  calls: { fn: Fn; args: Arg[] }[] = [];
  constructor(public answer: Answer) {}
  async transaction<T>(work: (tx: Tx) => Promise<T>): Promise<T> {
    return await work({
      call: (fn, args) => {
        this.calls.push({ fn, args });
        return Promise.resolve(this.answer(fn, args));
      },
    });
  }
  fns(): Fn[] {
    return this.calls.map((c) => c.fn);
  }
}

const ok = (extra: Row = {}): Row => ({ status: "ok", retry_after: null, ...extra });

function withKey(key: TestKey, rest: Answer): Answer {
  return (fn, args) => {
    if (fn === "ip_gate") return [ok()];
    if (fn === "credential_key") return [ok({ mailbox_id: M, public_key: key.pub, revoked: false })];
    return rest(fn, args);
  };
}

function row(over: Partial<SsoRow> = {}): SsoRow {
  return {
    provider: "okta",
    tenant: "",
    issuer: ISSUER,
    client_id: "client-1",
    domains: ["acme.com"],
    session_hours: 12,
    ...over,
  };
}

interface Idp {
  kid: string;
  alg: "RS256" | "ES256";
  priv: CryptoKey;
  jwk: JsonWebKey;
}

async function idp(alg: "RS256" | "ES256", kid = "k1"): Promise<Idp> {
  const params = alg === "RS256"
    ? { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }
    : { name: "ECDSA", namedCurve: "P-256" };
  const kp = (await crypto.subtle.generateKey(params, true, ["sign", "verify"])) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
  return { kid, alg, priv: kp.privateKey, jwk: { ...jwk, kid, use: "sig", alg } as JsonWebKey };
}

function jwks(...keys: Idp[]): Record<string, unknown> {
  return { keys: keys.map((k) => k.jwk) };
}

function enc(v: unknown): string {
  return b64urlEncode(new TextEncoder().encode(JSON.stringify(v)));
}

async function token(k: Idp, claims: Record<string, unknown>, header: Record<string, unknown> = {}): Promise<string> {
  const input = `${enc({ alg: k.alg, kid: k.kid, typ: "JWT", ...header })}.${enc(claims)}`;
  const params = k.alg === "RS256" ? { name: "RSASSA-PKCS1-v1_5" } : { name: "ECDSA", hash: "SHA-256" };
  const sig = new Uint8Array(await crypto.subtle.sign(params, k.priv, new TextEncoder().encode(input)));
  return `${input}.${b64urlEncode(sig)}`;
}

function claims(nonce: string, over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    iss: ISSUER,
    aud: "client-1",
    sub: "00u1",
    email: "Alice@Acme.com",
    email_verified: true,
    iat: AT - 10,
    exp: AT + 600,
    nonce,
    ...over,
  };
}

async function refusedToken(p: Promise<unknown>) {
  const e = await assertRejects(() => p);
  assert(e instanceof Refusal && e.code === "forbidden", String(e));
}

// ------------------------------------------------------------ the token

Deno.test("an RS256 and an ES256 token verify; the email comes back lower case", async () => {
  for (const alg of ["RS256", "ES256"] as const) {
    const k = await idp(alg);
    const who = await verifyIdToken(await token(k, claims("n1")), jwks(k), row(), "n1", AT);
    assertEquals(who, { subject: "00u1", email: "alice@acme.com" });
  }
});

Deno.test("every claim is checked", async () => {
  const k = await idp("ES256");
  const bad: Record<string, unknown>[] = [
    { iss: "https://evil.okta.com" },
    { aud: "other" },
    { aud: ["client-1", "other"] },
    { azp: "other" },
    { exp: AT - 301 },
    { iat: AT + 301 },
    { exp: undefined },
    { nonce: "n2" },
    { sub: "" },
    { email_verified: false },
    { email: "alice@evil-acme.com" },
    { email: "alice@sub.acme.com" },
  ];
  for (const over of bad) {
    await refusedToken(verifyIdToken(await token(k, claims("n1", over)), jwks(k), row(), "n1", AT));
  }
  // An audience array with azp is fine.
  await verifyIdToken(
    await token(k, claims("n1", { aud: ["client-1", "other"], azp: "client-1" })),
    jwks(k),
    row(),
    "n1",
    AT,
  );
});

Deno.test("header attacks are refused", async () => {
  const k = await idp("ES256");
  const other = await idp("ES256", "k2");
  const t = await token(k, claims("n1"));
  const [h, p, s] = t.split(".");
  for (
    const bad of [
      `${enc({ alg: "none", kid: "k1" })}.${p}.`,
      `${enc({ alg: "HS256", kid: "k1" })}.${p}.${s}`,
      `${enc({ alg: "ES256", kid: "k1", crit: ["x"] })}.${p}.${s}`,
      `${enc({ alg: "ES256" })}.${p}.${s}`,
      `${h}.${enc(claims("n1", { sub: "someone-else" }))}.${s}`,
      `${h}.${p}`,
      "x".repeat(9000),
    ]
  ) {
    await refusedToken(verifyIdToken(bad, jwks(k), row(), "n1", AT));
  }
  // The right kid with another key's material, and an unknown kid.
  await refusedToken(verifyIdToken(t, { keys: [{ ...other.jwk, kid: "k1" }] }, row(), "n1", AT));
  await refusedToken(verifyIdToken(t, jwks(other), row(), "n1", AT));
  // A key announced for another use or algorithm is skipped.
  await refusedToken(verifyIdToken(t, { keys: [{ ...k.jwk, use: "enc" }] }, row(), "n1", AT));
  await refusedToken(verifyIdToken(t, { keys: [{ ...k.jwk, alg: "RS256" }] }, row(), "n1", AT));
});

Deno.test("Google needs hd in the domains; Entra needs the tenant", async () => {
  const k = await idp("RS256");
  const g = row({ provider: "google", issuer: "https://accounts.google.com" });
  const gc = (over: Record<string, unknown>) =>
    claims("n1", { iss: "accounts.google.com", hd: "acme.com", email: "bob@acme.com", ...over });
  assertEquals((await verifyIdToken(await token(k, gc({})), jwks(k), g, "n1", AT)).email, "bob@acme.com");
  await refusedToken(verifyIdToken(await token(k, gc({ hd: undefined })), jwks(k), g, "n1", AT));
  await refusedToken(verifyIdToken(await token(k, gc({ hd: "gmail.com" })), jwks(k), g, "n1", AT));

  const tenant = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";
  const e = row({ provider: "entra", tenant, issuer: `https://login.microsoftonline.com/${tenant}/v2.0` });
  const ec = (over: Record<string, unknown>) =>
    claims("n1", {
      iss: e.issuer,
      tid: tenant,
      email: undefined,
      email_verified: undefined,
      preferred_username: "Carol@acme.com",
      ...over,
    });
  assertEquals((await verifyIdToken(await token(k, ec({})), jwks(k), e, "n1", AT)).email, "carol@acme.com");
  await refusedToken(verifyIdToken(await token(k, ec({ tid: "x" })), jwks(k), e, "n1", AT));
  await refusedToken(
    verifyIdToken(await token(k, ec({ preferred_username: "carol@other.com" })), jwks(k), e, "n1", AT),
  );
});

Deno.test("the session nonce binds the credential and the challenge", async () => {
  const a = await sessionNonce(new Uint8Array(16).fill(1), new Uint8Array(16).fill(2));
  assertEquals(a.length, 43);
  assert(a !== await sessionNonce(new Uint8Array(16).fill(1), new Uint8Array(16).fill(3)));
  assert(a !== await sessionNonce(new Uint8Array(16).fill(4), new Uint8Array(16).fill(2)));
});

// ------------------------------------------------------------ the JWKS

function fakeFetch(docs: Record<string, unknown>, seen: string[]): Fetch {
  return (input: string) => {
    seen.push(input);
    const d = docs[input];
    if (d === undefined) return Promise.resolve(new Response("no", { status: 404 }));
    return Promise.resolve(new Response(typeof d === "string" ? d : JSON.stringify(d), { status: 200 }));
  };
}

Deno.test("JWKS through discovery, cached, https only, bounded", async () => {
  const k = await idp("ES256");
  const seen: string[] = [];
  const cache = new JwksCache(fakeFetch({
    [`${ISSUER}/.well-known/openid-configuration`]: { jwks_uri: `${ISSUER}/keys` },
    [`${ISSUER}/keys`]: jwks(k),
  }, seen));
  assertEquals(await cache.get(ISSUER, NOW), jwks(k));
  await cache.get(ISSUER, NOW + 1000);
  assertEquals(seen.length, 2, "second read from the cache");
  // A forced refresh within a minute stays on the cache.
  await cache.get(ISSUER, NOW + 2000, true);
  assertEquals(seen.length, 2);

  const http = new JwksCache(fakeFetch({
    [`${ISSUER}/.well-known/openid-configuration`]: { jwks_uri: "http://acme.okta.com/keys" },
  }, []));
  const e1 = await assertRejects(() => http.get(ISSUER, NOW));
  assert(e1 instanceof Refusal && e1.code === "retry");

  const big = new JwksCache(fakeFetch({
    [`${ISSUER}/.well-known/openid-configuration`]: "x".repeat(70 * 1024),
  }, []));
  const e2 = await assertRejects(() => big.get(ISSUER, NOW));
  assert(e2 instanceof Refusal && e2.code === "retry");
});

// ------------------------------------------------------------ the routes

function deps(db: FakeDb, cache: JwksCache): Deps {
  return {
    db,
    signer: { upload: () => Promise.resolve(""), download: () => Promise.resolve("") },
    ipSecret: new TextEncoder().encode("ip secret of the day, test only"),
    ipSource: DEFAULT_IP_SOURCE,
    openSignup: false,
    publishableKey: undefined,
    realtimeUrl: undefined,
    now: () => NOW,
    sleep: () => Promise.resolve(),
    jwks: cache,
  };
}

async function signed(key: TestKey, method: string, target: string, body?: Uint8Array): Promise<Request> {
  const headers = await signedHeaders(key, { method, target, body, created: AT });
  headers.set("x-forwarded-for", "203.0.113.7");
  return new Request(`http://localhost/mailbox${target}`, {
    method,
    headers,
    body: body && body.length ? (body as BodyInit) : undefined,
  });
}

function jsonBytes(v: unknown): Uint8Array {
  return new TextEncoder().encode(JSON.stringify(v));
}

async function assertError(r: Response, code: Code) {
  assertEquals(r.status, CODES[code].status, `status for ${code}`);
  assertEquals(
    new Uint8Array(await r.arrayBuffer()),
    proto.encodeError({ code: CODES[code].wire, retry_after: null }),
  );
}

function b64(b: Uint8Array): string {
  return btoa(String.fromCharCode(...b));
}

Deno.test("GET org-sso answers the blob and fields as JSON; absent stays absent", async () => {
  const k = await newKey();
  const target = `/v1/mailboxes/${MHEX}/org-sso`;
  const db = new FakeDb(withKey(k, () => [ok({ signed: new Uint8Array([1, 2, 3]), ...row() })]));
  const r = await handler(deps(db, new JwksCache(() => Promise.reject())))(await signed(k, "GET", target));
  assertEquals(r.status, 200);
  const v = await r.json();
  assertEquals(v.signed, "AQID");
  assertEquals(v.issuer, ISSUER);
  assertEquals(v.session_hours, 12);
  assertEquals(db.fns(), ["ip_gate", "credential_key", "api_org_sso_get"]);

  const none = new FakeDb(withKey(k, () => [{ status: "absent", retry_after: null }]));
  await assertError(
    await handler(deps(none, new JwksCache(() => Promise.reject())))(await signed(k, "GET", target)),
    "absent",
  );
});

Deno.test("PUT org-sso passes typed fields to SQL; bad JSON never reaches it", async () => {
  const k = await newKey();
  const target = `/v1/mailboxes/${MHEX}/org-sso`;
  const body = { signed: b64(new Uint8Array([9, 9])), ...row() };
  const db = new FakeDb(withKey(k, () => [ok()]));
  const r = await handler(deps(db, new JwksCache(() => Promise.reject())))(
    await signed(k, "PUT", target, jsonBytes(body)),
  );
  assertEquals(r.status, 204);
  assertEquals(db.fns(), ["ip_gate", "credential_key", "api_org_sso_set"]);
  assertEquals(db.calls[2].args.slice(4).map((x) => [x.type, x.value]), [
    ["bytea", new Uint8Array([9, 9])],
    ["text", "okta"],
    ["text", ""],
    ["text", ISSUER],
    ["text", "client-1"],
    ["text[]", ["acme.com"]],
    ["smallint", 12],
  ]);
  for (
    const bad of [
      new TextEncoder().encode("not json"),
      jsonBytes([1]),
      jsonBytes({ ...body, signed: "" }),
      jsonBytes({ ...body, session_hours: 169 }),
      jsonBytes({ ...body, session_hours: 1.5 }),
      jsonBytes({ ...body, domains: "acme.com" }),
      jsonBytes({ ...body, issuer: 7 }),
    ]
  ) {
    const db2 = new FakeDb(withKey(k, () => [ok()]));
    await assertError(
      await handler(deps(db2, new JwksCache(() => Promise.reject())))(await signed(k, "PUT", target, bad)),
      "malformed",
    );
    assert(!db2.fns().includes("api_org_sso_set"));
  }
});

Deno.test("POST org-sso/session verifies the token before the session opens", async () => {
  const k = await newKey();
  const idpKey = await idp("RS256");
  const target = `/v1/mailboxes/${MHEX}/org-sso/session`;
  const challenge = new Uint8Array(16).fill(7);
  const nonce = await sessionNonce(k.id, challenge);
  const docs = {
    [`${ISSUER}/.well-known/openid-configuration`]: { jwks_uri: `${ISSUER}/keys` },
    [`${ISSUER}/keys`]: jwks(idpKey),
  };
  const answer = (fn: Fn) => {
    if (fn === "org_sso_lookup") return [row() as unknown as Row];
    if (fn === "api_org_sso_session") return [ok({ expires_at: new Date(NOW + 12 * 3600 * 1000) })];
    return [ok()];
  };

  const db = new FakeDb(withKey(k, answer));
  const t = await token(idpKey, claims(nonce));
  const r = await handler(deps(db, new JwksCache(fakeFetch(docs, []))))(
    await signed(k, "POST", target, jsonBytes({ id_token: t, challenge: b64(challenge) })),
  );
  assertEquals(r.status, 200);
  assertEquals(await r.json(), { expires_at: AT + 12 * 3600 });
  assertEquals(db.fns(), ["ip_gate", "credential_key", "org_sso_lookup", "api_org_sso_session"]);
  assertEquals(db.calls[3].args.slice(4).map((x) => x.value), ["00u1", "alice@acme.com"]);

  // A token for another credential's nonce, or a replayed challenge from
  // another request, never opens a session.
  const stolen = await token(idpKey, claims(await sessionNonce(new Uint8Array(16), challenge)));
  const db2 = new FakeDb(withKey(k, answer));
  await assertError(
    await handler(deps(db2, new JwksCache(fakeFetch(docs, []))))(
      await signed(k, "POST", target, jsonBytes({ id_token: stolen, challenge: b64(challenge) })),
    ),
    "forbidden",
  );
  assert(!db2.fns().includes("api_org_sso_session"));

  // No configuration (or hours 0): forbidden, no IdP call.
  const seen: string[] = [];
  const db3 = new FakeDb(withKey(k, (fn) => (fn === "org_sso_lookup" ? [] : [ok()])));
  await assertError(
    await handler(deps(db3, new JwksCache(fakeFetch(docs, seen))))(
      await signed(k, "POST", target, jsonBytes({ id_token: t, challenge: b64(challenge) })),
    ),
    "forbidden",
  );
  assertEquals(seen, []);

  // A challenge of the wrong size is malformed.
  const db4 = new FakeDb(withKey(k, answer));
  await assertError(
    await handler(deps(db4, new JwksCache(fakeFetch(docs, []))))(
      await signed(k, "POST", target, jsonBytes({ id_token: t, challenge: b64(new Uint8Array(8)) })),
    ),
    "malformed",
  );
});

Deno.test("PUT org-sso/gate/{c} is one api_org_sso_gate call", async () => {
  const k = await newKey();
  const target = `/v1/mailboxes/${MHEX}/org-sso/gate/${"ab".repeat(16)}`;
  const db = new FakeDb(withKey(k, () => [ok()]));
  const r = await handler(deps(db, new JwksCache(() => Promise.reject())))(
    await signed(k, "PUT", target, jsonBytes({ gated: true })),
  );
  assertEquals(r.status, 204);
  assertEquals(db.calls[2].fn, "api_org_sso_gate");
  assertEquals(db.calls[2].args.slice(4).map((x) => x.value), [new Uint8Array(16).fill(0xab), true]);
  const db2 = new FakeDb(withKey(k, () => [ok()]));
  await assertError(
    await handler(deps(db2, new JwksCache(() => Promise.reject())))(
      await signed(k, "PUT", target, jsonBytes({ gated: "yes" })),
    ),
    "malformed",
  );
});
