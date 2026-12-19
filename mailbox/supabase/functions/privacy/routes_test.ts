import { assert, assertEquals } from "@std/assert";
import { edSign, newKey, type TestKey } from "../mailbox/testutil.ts";
import { DEFAULT_IP_SOURCE } from "../mailbox/ip.ts";
import { agentKey, b64, hex, newAgentSecret, sealTo, sha256 } from "./crypto.ts";
import { type Deps, handler, MANDATE_VERSION, mandateMessage, normalizeEmail, tick } from "./routes.ts";
import { BASE, breach, FakeHibp, FakeMailer, MemoryStore, signed } from "./testutil.ts";

const T0 = Date.parse("2026-12-04T10:00:00Z");
const CRON = "c".repeat(40);
const OPERATOR = "o".repeat(40);
const AGENT_PRIV = newAgentSecret(new Uint8Array(64).fill(7), new Uint8Array(32).fill(7));

interface World {
  deps: Deps;
  store: MemoryStore;
  hibp: FakeHibp;
  mailer: FakeMailer;
  clock: { now: number };
  call: (req: Request) => Promise<Response>;
  logs: Record<string, unknown>[];
}

async function world(opts: { agent?: boolean } = {}): Promise<World> {
  const store = new MemoryStore();
  const hibp = new FakeHibp();
  const mailer = new FakeMailer();
  const clock = { now: T0 };
  const logs: Record<string, unknown>[] = [];
  const deps: Deps = {
    store,
    hibp,
    mailer,
    codeFrom: "Cleon <privacy@somalabs.me>",
    emailHmacSecret: new Uint8Array(32).fill(1),
    atRestKey: new Uint8Array(32).fill(2),
    ipSecret: new Uint8Array(32).fill(3),
    ipSource: DEFAULT_IP_SOURCE,
    agent: {
      enabled: opts.agent ?? true,
      key: await agentKey(AGENT_PRIV),
      from: "Cleon Agent <agent@somalabs.me>",
      replyTo: "agent@somalabs.me",
      postal: "Soma Labs, 1 Test Street",
    },
    cronKey: CRON,
    operatorKey: OPERATOR,
    now: () => clock.now,
    randomCode: () => "123456",
    log: (l) => logs.push(l),
  };
  return { deps, store, hibp, mailer, clock, call: handler(deps), logs };
}

const sec = (w: World) => Math.floor(w.clock.now / 1000);

async function post(w: World, key: TestKey, target: string, body: unknown) {
  const res = await w.call(await signed(key, "POST", target, body, sec(w)));
  return { status: res.status, body: await res.json(), headers: res.headers };
}

async function verified(w: World, key: TestKey, email: string) {
  assertEquals((await post(w, key, "/v1/emails/code", { email })).status, 200);
  assertEquals((await post(w, key, "/v1/emails/verify", { email, code: "123456" })).status, 200);
}

// ------------------------------------------------------------------ basics

Deno.test("config is public and names the agent key", async () => {
  const w = await world();
  const res = await w.call(new Request(BASE + "/v1/config"));
  const j = await res.json();
  assertEquals(res.status, 200);
  assertEquals(j.hibp, true);
  assertEquals(j.agent, true);
  assertEquals(j.mandate_version, MANDATE_VERSION);
  assertEquals(j.attribution, "https://haveibeenpwned.com");
  assertEquals(j.agent_seal_key, b64((await agentKey(AGENT_PRIV)).publicKey));
});

Deno.test("config says agent off when disabled", async () => {
  const w = await world({ agent: false });
  const j = await (await w.call(new Request(BASE + "/v1/config"))).json();
  assertEquals(j.agent, false);
});

Deno.test("unknown path is no_route", async () => {
  const w = await world();
  const res = await w.call(new Request(BASE + "/v1/nothing"));
  assertEquals(res.status, 404);
  assertEquals((await res.json()).error, "no_route");
});

Deno.test("normalizeEmail trims, lowercases and refuses junk", () => {
  assertEquals(normalizeEmail("  Ana@Example.COM "), "ana@example.com");
  assertEquals(normalizeEmail("no-at"), null);
  assertEquals(normalizeEmail("a@b"), null);
  assertEquals(normalizeEmail("a@@b.com"), null);
  assertEquals(normalizeEmail("a b@c.com"), null);
  assertEquals(normalizeEmail(42), null);
});

// ------------------------------------------------------------ authentication

Deno.test("bad signature is refused", async () => {
  const w = await world();
  const key = await newKey();
  const other = await newKey();
  const req = await signed(key, "POST", "/v1/emails/code", { email: "a@b.com" }, sec(w));
  req.headers.set("privacy-key", b64(other.pub));
  const res = await w.call(req);
  assertEquals(res.status, 401);
  assertEquals((await res.json()).error, "bad_signature");
});

Deno.test("missing privacy key is refused", async () => {
  const w = await world();
  const key = await newKey();
  const req = await signed(key, "POST", "/v1/emails/code", { email: "a@b.com" }, sec(w));
  req.headers.delete("privacy-key");
  assertEquals((await w.call(req)).status, 401);
});

Deno.test("stale request is refused", async () => {
  const w = await world();
  const key = await newKey();
  const res = await w.call(await signed(key, "POST", "/v1/emails/code", { email: "a@b.com" }, sec(w) - 3600));
  assertEquals(res.status, 401);
  assertEquals((await res.json()).error, "stale_request");
});

Deno.test("replayed nonce is refused", async () => {
  const w = await world();
  const key = await newKey();
  const nonce = new Uint8Array(16).fill(9);
  const a = await w.call(await signed(key, "POST", "/v1/emails/code", { email: "a@b.com" }, sec(w), { nonce }));
  assertEquals(a.status, 200);
  const b = await w.call(await signed(key, "POST", "/v1/emails/code", { email: "a@b.com" }, sec(w), { nonce }));
  assertEquals(b.status, 401);
  assertEquals((await b.json()).error, "replayed");
});

Deno.test("first call stores the client key", async () => {
  const w = await world();
  const key = await newKey();
  await post(w, key, "/v1/emails/code", { email: "a@b.com" });
  assert(w.store.hasClient(key.id, key.pub));
});

// --------------------------------------------------------------- email codes

Deno.test("code is mailed to the address, never logged", async () => {
  const w = await world();
  const key = await newKey();
  const r = await post(w, key, "/v1/emails/code", { email: " Ana@Example.com" });
  assertEquals(r.status, 200);
  assertEquals(r.body.status, "sent");
  assertEquals(w.mailer.sent.length, 1);
  assertEquals(w.mailer.sent[0].to, "ana@example.com");
  assert(w.mailer.sent[0].text.includes("123456"));
  assert(!JSON.stringify(w.logs).includes("ana@example.com"));
});

Deno.test("code needs HIBP configured", async () => {
  const w = await world();
  w.deps.hibp = null;
  const call = handler(w.deps);
  const key = await newKey();
  const res = await call(await signed(key, "POST", "/v1/emails/code", { email: "a@b.com" }, sec(w)));
  assertEquals(res.status, 501);
});

Deno.test("code quota is five per hour per key", async () => {
  const w = await world();
  const key = await newKey();
  for (let i = 0; i < 5; i++) assertEquals((await post(w, key, "/v1/emails/code", { email: "a@b.com" })).status, 200);
  const r = await post(w, key, "/v1/emails/code", { email: "a@b.com" });
  assertEquals(r.status, 429);
  assertEquals(r.body.error, "quota");
  assertEquals(r.headers.get("retry-after"), "3600");
});

Deno.test("mail failure is unavailable", async () => {
  const w = await world();
  w.mailer.fail = true;
  const key = await newKey();
  assertEquals((await post(w, key, "/v1/emails/code", { email: "a@b.com" })).status, 503);
});

Deno.test("verify accepts the right code once", async () => {
  const w = await world();
  const key = await newKey();
  await post(w, key, "/v1/emails/code", { email: "a@b.com" });
  const ok = await post(w, key, "/v1/emails/verify", { email: "a@b.com", code: "123456" });
  assertEquals(ok.status, 200);
  assertEquals(ok.body.status, "verified");
  const again = await post(w, key, "/v1/emails/verify", { email: "a@b.com", code: "123456" });
  assertEquals(again.status, 403);
});

Deno.test("verify refuses a wrong code and locks after five attempts", async () => {
  const w = await world();
  const key = await newKey();
  await post(w, key, "/v1/emails/code", { email: "a@b.com" });
  for (let i = 0; i < 5; i++) {
    const r = await post(w, key, "/v1/emails/verify", { email: "a@b.com", code: "000000" });
    assertEquals(r.body.error, "bad_code");
  }
  const r = await post(w, key, "/v1/emails/verify", { email: "a@b.com", code: "123456" });
  assertEquals(r.body.error, "bad_code");
});

Deno.test("verify refuses an expired code", async () => {
  const w = await world();
  const key = await newKey();
  await post(w, key, "/v1/emails/code", { email: "a@b.com" });
  w.clock.now += 11 * 60_000;
  assertEquals((await post(w, key, "/v1/emails/verify", { email: "a@b.com", code: "123456" })).status, 403);
});

Deno.test("a code of another key does not verify", async () => {
  const w = await world();
  const a = await newKey();
  const b = await newKey();
  await post(w, a, "/v1/emails/code", { email: "a@b.com" });
  assertEquals((await post(w, b, "/v1/emails/verify", { email: "a@b.com", code: "123456" })).status, 403);
});

Deno.test("sixth address is refused", async () => {
  const w = await world();
  const key = await newKey();
  for (let i = 0; i < 5; i++) {
    w.clock.now += 3600_000;
    await verified(w, key, `u${i}@b.com`);
  }
  w.clock.now += 3600_000;
  assertEquals((await post(w, key, "/v1/emails/code", { email: "u9@b.com" })).status, 429);
});

Deno.test("stored address is sealed, not plain", async () => {
  const w = await world();
  const key = await newKey();
  await verified(w, key, "a@b.com");
  const row = [...w.store.emails.values()][0];
  assert(!new TextDecoder().decode(row.emailSealed).includes("a@b.com"));
});

// ---------------------------------------------------------------- breach check

Deno.test("check needs a verified address", async () => {
  const w = await world();
  const key = await newKey();
  const r = await post(w, key, "/v1/emails/check", { email: "a@b.com" });
  assertEquals(r.status, 403);
  assertEquals(r.body.error, "not_verified");
  assertEquals(w.hibp.calls, 0);
});

Deno.test("check returns breaches then serves the cache for a day", async () => {
  const w = await world();
  const key = await newKey();
  await verified(w, key, "a@b.com");
  w.hibp.answers.push({ kind: "ok", breaches: [breach("Adobe")] });
  const first = await post(w, key, "/v1/emails/check", { email: "a@b.com" });
  assertEquals(first.status, 200);
  assertEquals(first.body.status, "ok");
  assertEquals(first.body.cached, false);
  assertEquals(first.body.breaches[0].name, "Adobe");
  assertEquals(first.body.new_breaches, []);
  w.clock.now += 3600_000;
  const second = await post(w, key, "/v1/emails/check", { email: "a@b.com" });
  assertEquals(second.body.cached, true);
  assertEquals(second.body.breaches[0].name, "Adobe");
  assertEquals(w.hibp.calls, 1);
});

Deno.test("check after a day names new breaches", async () => {
  const w = await world();
  const key = await newKey();
  await verified(w, key, "a@b.com");
  w.hibp.answers.push({ kind: "ok", breaches: [breach("Adobe")] });
  await post(w, key, "/v1/emails/check", { email: "a@b.com" });
  w.clock.now += 25 * 3600_000;
  w.hibp.answers.push({ kind: "ok", breaches: [breach("Adobe"), breach("Canva")] });
  const r = await post(w, key, "/v1/emails/check", { email: "a@b.com" });
  assertEquals(r.body.new_breaches, ["Canva"]);
});

Deno.test("no breach is an empty list", async () => {
  const w = await world();
  const key = await newKey();
  await verified(w, key, "a@b.com");
  const r = await post(w, key, "/v1/emails/check", { email: "a@b.com" });
  assertEquals(r.body.breaches, []);
});

Deno.test("HIBP rate limit is pending with retry_after", async () => {
  const w = await world();
  const key = await newKey();
  await verified(w, key, "a@b.com");
  w.hibp.answers.push({ kind: "rate", retryAfter: 7 });
  const r = await post(w, key, "/v1/emails/check", { email: "a@b.com" });
  assertEquals(r.status, 200);
  assertEquals(r.body, { status: "pending", retry_after: 7 });
});

Deno.test("global HIBP budget queues as pending", async () => {
  const w = await world();
  const keys = [];
  for (let i = 0; i < 9; i++) {
    // Codes are capped at five an hour per client address too.
    w.clock.now += 3600_000;
    const k = await newKey();
    await verified(w, k, "a@b.com");
    keys.push(k);
  }
  const results = [];
  for (const k of keys) results.push((await post(w, k, "/v1/emails/check", { email: "a@b.com" })).body.status);
  assertEquals(results.filter((s) => s === "pending").length, 1);
  assertEquals(w.hibp.calls, 8);
});

Deno.test("HIBP error is unavailable and logged without address", async () => {
  const w = await world();
  const key = await newKey();
  await verified(w, key, "a@b.com");
  w.hibp.answers.push({ kind: "error", status: 500 });
  const r = await post(w, key, "/v1/emails/check", { email: "a@b.com" });
  assertEquals(r.status, 503);
  assert(w.logs.some((l) => l.message === "hibp_error"));
  assert(!JSON.stringify(w.logs).includes("a@b.com"));
});

Deno.test("remove forgets the address", async () => {
  const w = await world();
  const key = await newKey();
  await verified(w, key, "a@b.com");
  assertEquals((await post(w, key, "/v1/emails/remove", { email: "a@b.com" })).status, 200);
  assertEquals((await post(w, key, "/v1/emails/check", { email: "a@b.com" })).body.error, "not_verified");
});

// ------------------------------------------------------------------- mandates

const PROFILE = {
  full_name: "Ana Example",
  email: "a@b.com",
  identifiers: ["+33 6 00 00 00 00"],
  city: "Lyon",
  region: "",
  country: "FR",
  residency: "eu",
  mandate_text: "I, Ana Example, authorize Soma Labs to act as my agent.",
};

const BROKERS = [
  { id: "acme-data", name: "Acme Data", email: "privacy@acme.example", law: "gdpr", language: "en" },
  { id: "form-only", name: "Form Only", email: null, law: "gdpr", language: "en" },
];

async function mandateBody(key: TestKey, profile: Record<string, unknown> = PROFILE, overrides = {}) {
  const pub = (await agentKey(AGENT_PRIV)).publicKey;
  const sealed = await sealTo(pub, new TextEncoder().encode(JSON.stringify(profile)));
  const textSha = hex(await sha256(String(profile.mandate_text)));
  const starts = "2026-12-04", ends = "2027-12-03";
  const msg = await mandateMessage(textSha, starts, ends, sealed, BROKERS.map((b) => b.id));
  const sig = await edSign(key, msg);
  return {
    email: "a@b.com",
    mandate_version: MANDATE_VERSION,
    text_sha256: textSha,
    starts,
    ends,
    signature: b64(sig),
    sealed_profile: b64(sealed),
    brokers: BROKERS,
    app_version: "1.2.0",
    ...overrides,
  };
}

async function newMandate(w: World, key: TestKey): Promise<string> {
  await verified(w, key, "a@b.com");
  const r = await post(w, key, "/v1/agent/mandates", await mandateBody(key));
  assertEquals(r.status, 200, JSON.stringify(r.body));
  return r.body.id;
}

Deno.test("mandate queues email brokers and marks form brokers needs_action", async () => {
  const w = await world();
  const key = await newKey();
  const id = await newMandate(w, key);
  const res = await w.call(await signed(key, "GET", `/v1/agent/mandates/${id}`, undefined, sec(w)));
  const j = await res.json();
  assertEquals(res.status, 200);
  assertEquals(j.revoked, false);
  const by = Object.fromEntries(j.requests.map((r: { broker_id: string; status: string }) => [r.broker_id, r.status]));
  assertEquals(by, { "acme-data": "queued", "form-only": "needs_action" });
});

Deno.test("mandate needs a verified address", async () => {
  const w = await world();
  const key = await newKey();
  const r = await post(w, key, "/v1/agent/mandates", await mandateBody(key));
  assertEquals(r.body.error, "not_verified");
});

Deno.test("mandate with a signature of another key is refused", async () => {
  const w = await world();
  const key = await newKey();
  const other = await newKey();
  await verified(w, key, "a@b.com");
  const r = await post(w, key, "/v1/agent/mandates", await mandateBody(other));
  assertEquals(r.status, 401);
  assertEquals(r.body.error, "bad_signature");
});

Deno.test("mandate whose text hash does not match is refused", async () => {
  const w = await world();
  const key = await newKey();
  await verified(w, key, "a@b.com");
  const body = await mandateBody(key, { ...PROFILE, mandate_text: "Something else" });
  const r = await post(w, key, "/v1/agent/mandates", { ...body, text_sha256: hex(await sha256(PROFILE.mandate_text)) });
  assertEquals(r.status, 401);
});

Deno.test("mandate whose profile names another address is refused", async () => {
  const w = await world();
  const key = await newKey();
  await verified(w, key, "a@b.com");
  const r = await post(w, key, "/v1/agent/mandates", await mandateBody(key, { ...PROFILE, email: "x@y.com" }));
  assertEquals(r.status, 400);
});

Deno.test("mandate longer than a year is refused", async () => {
  const w = await world();
  const key = await newKey();
  await verified(w, key, "a@b.com");
  const r = await post(w, key, "/v1/agent/mandates", await mandateBody(key, PROFILE, { ends: "2028-01-01" }));
  assertEquals(r.status, 400);
});

Deno.test("mandate is disabled when the agent is off", async () => {
  const w = await world({ agent: false });
  const key = await newKey();
  await verified(w, key, "a@b.com");
  const r = await post(w, key, "/v1/agent/mandates", await mandateBody(key));
  assertEquals(r.status, 503);
  assertEquals(r.body.error, "disabled");
});

Deno.test("mandate of another key is not_found", async () => {
  const w = await world();
  const key = await newKey();
  const other = await newKey();
  const id = await newMandate(w, key);
  const res = await w.call(await signed(other, "GET", `/v1/agent/mandates/${id}`, undefined, sec(w)));
  assertEquals(res.status, 404);
  const rv = await post(w, other, `/v1/agent/mandates/${id}/revoke`, {});
  assertEquals(rv.status, 404);
});

// ----------------------------------------------------------------------- tick

async function cronTick(w: World) {
  const res = await w.call(
    new Request(BASE + "/v1/agent/tick", { method: "POST", headers: { authorization: `Bearer ${CRON}` } }),
  );
  return { status: res.status, body: await res.json() };
}

Deno.test("tick needs the cron key", async () => {
  const w = await world();
  const res = await w.call(
    new Request(BASE + "/v1/agent/tick", { method: "POST", headers: { authorization: "Bearer nope" } }),
  );
  assertEquals(res.status, 401);
});

Deno.test("tick sends the first letter with the mandate, then follows up at the deadline", async () => {
  const w = await world();
  const key = await newKey();
  await newMandate(w, key);
  w.mailer.sent = [];
  const first = await cronTick(w);
  assertEquals(first.body, { sent: 1, failed: 0 });
  const mail = w.mailer.sent[0];
  assertEquals(mail.to, "privacy@acme.example");
  assert(mail.replyTo!.startsWith("agent+"));
  assert(mail.text.includes("Ana Example"));
  assertEquals(mail.attachments?.length, 1);
  const req = [...w.store.requests.values()].find((r) => r.brokerId === "acme-data")!;
  assertEquals(req.status, "sent");
  assertEquals((await cronTick(w)).body.sent, 0);
  w.clock.now = req.nextAt!.getTime();
  assertEquals((await cronTick(w)).body.sent, 1);
  assertEquals(req.status, "follow_up_sent");
  assertEquals(req.followUps, 1);
  w.clock.now = req.nextAt!.getTime();
  assertEquals((await cronTick(w)).body.sent, 1);
  assertEquals(req.followUps, 2);
  assertEquals(req.nextAt, null);
  w.clock.now += 400 * 86_400_000;
  assertEquals((await cronTick(w)).body.sent, 0);
});

Deno.test("tick retries later when the mail fails", async () => {
  const w = await world();
  const key = await newKey();
  await newMandate(w, key);
  w.mailer.fail = true;
  assertEquals((await cronTick(w)).body, { sent: 0, failed: 1 });
  const req = [...w.store.requests.values()].find((r) => r.brokerId === "acme-data")!;
  assertEquals(req.status, "queued");
  assertEquals(req.nextAt!.getTime(), w.clock.now + 3600_000);
  assert(w.store.events.some((e) => e.kind === "send_failed"));
});

Deno.test("revoke cancels queued requests and the tick sends nothing", async () => {
  const w = await world();
  const key = await newKey();
  const id = await newMandate(w, key);
  w.mailer.sent = [];
  const r = await post(w, key, `/v1/agent/mandates/${id}/revoke`, {});
  assertEquals(r.status, 200);
  assertEquals((await cronTick(w)).body.sent, 0);
  assertEquals(w.mailer.sent.length, 0);
  assert([...w.store.requests.values()].every((q) => q.status === "cancelled"));
  const res = await w.call(await signed(key, "GET", `/v1/agent/mandates/${id}`, undefined, sec(w)));
  assertEquals((await res.json()).revoked, true);
});

Deno.test("tick also runs cleanup, and does nothing else when the agent is off", async () => {
  const w = await world({ agent: false });
  assertEquals((await cronTick(w)).body, { sent: 0, failed: 0 });
  assertEquals(w.store.cleanups, 1);
});

Deno.test("tick logs counts only", async () => {
  const w = await world();
  const key = await newKey();
  await newMandate(w, key);
  await tick(w.deps);
  const line = w.logs.find((l) => l.message === "agent_tick")!;
  assertEquals(Object.keys(line).sort(), ["failed", "message", "sent"]);
});

// ------------------------------------------------------------------- operator

Deno.test("operator status needs the operator key", async () => {
  const w = await world();
  const key = await newKey();
  await newMandate(w, key);
  const rid = [...w.store.requests.keys()][0];
  const url = BASE + `/v1/agent/requests/${rid}/status`;
  const body = JSON.stringify({ status: "completed" });
  const bad = await w.call(new Request(url, { method: "POST", headers: { authorization: `Bearer ${CRON}` }, body }));
  assertEquals(bad.status, 401);
  const ok = await w.call(new Request(url, { method: "POST", headers: { authorization: `Bearer ${OPERATOR}` }, body }));
  assertEquals(ok.status, 200);
  assertEquals(w.store.requests.get(rid)!.status, "completed");
  const junk = await w.call(
    new Request(url, {
      method: "POST",
      headers: { authorization: `Bearer ${OPERATOR}` },
      body: JSON.stringify({ status: "sent" }),
    }),
  );
  assertEquals(junk.status, 400);
});
