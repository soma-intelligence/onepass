import { assert, assertEquals, assertRejects } from "@std/assert";
import {
  agentKey,
  b64,
  b64url,
  hmac,
  newAgentSecret,
  openAtRest,
  openSealed,
  sealAtRest,
  sealTo,
  unb64,
} from "./crypto.ts";
import { mapBreach, plainText } from "./hibp.ts";

const enc = new TextEncoder();

const AGENT = newAgentSecret(new Uint8Array(64).fill(5), new Uint8Array(32).fill(5));

Deno.test("seal to the agent key opens with the agent key", async () => {
  const agent = await agentKey(AGENT);
  assertEquals(agent.publicKey.length, 1600);
  const blob = await sealTo(agent.publicKey, enc.encode("profile"));
  assertEquals(blob[0], 2);
  assertEquals(new TextDecoder().decode(await openSealed(agent, blob)), "profile");
});

Deno.test("sealed blob does not open with another key or when altered", async () => {
  const agent = await agentKey(AGENT);
  const other = await agentKey(newAgentSecret(new Uint8Array(64).fill(6), new Uint8Array(32).fill(5)));
  const blob = await sealTo(agent.publicKey, enc.encode("profile"));
  // Same X25519 key, other ML-KEM key: the ML-KEM half alone keeps it closed.
  await assertRejects(() => openSealed(other, blob));
  for (const at of [0, 1, 1568, 1600, 1601, blob.length - 1]) {
    const bad = blob.slice();
    bad[at] ^= 1;
    await assertRejects(() => openSealed(agent, bad), Error, undefined, `byte ${at}`);
  }
  // The old X25519-only key (32 bytes) is refused.
  await assertRejects(() => agentKey(new Uint8Array(32).fill(5)));
});

Deno.test("a blob sealed by the core opens here (testdata/seal-v2.json)", async () => {
  const v = JSON.parse(await Deno.readTextFile(new URL("./testdata/seal-v2.json", import.meta.url)));
  const agent = await agentKey(unb64(v.secret));
  assertEquals(b64(agent.publicKey), v.public);
  assertEquals(new TextDecoder().decode(await openSealed(agent, unb64(v.blob))), v.plaintext);
});

Deno.test("agent secret from a seed matches the core's ML-KEM key (same vector)", async () => {
  const v = JSON.parse(await Deno.readTextFile(new URL("./testdata/seal-v2.json", import.meta.url)));
  assertEquals(b64(newAgentSecret(new Uint8Array(64).fill(7), new Uint8Array(32).fill(9))), v.secret);
});

Deno.test("agent X25519 public key follows RFC 7748 (section 6.1 vector)", async () => {
  // RFC 7748 section 6.1, Alice's private key and public key, after an ML-KEM key.
  const priv = new Uint8Array(
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a".match(/../g)!.map((h) => parseInt(h, 16)),
  );
  const { x25519Public, publicKey } = await agentKey(newAgentSecret(new Uint8Array(64).fill(5), priv));
  const hex = Array.from(x25519Public, (b) => b.toString(16).padStart(2, "0")).join("");
  assertEquals(hex, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
  assertEquals(publicKey.slice(1568), x25519Public);
});

Deno.test("at-rest seal is bound to its AAD", async () => {
  const key = new Uint8Array(32).fill(9);
  const blob = await sealAtRest(key, "a@b.com", enc.encode("aad1"));
  assertEquals(new TextDecoder().decode(await openAtRest(key, blob, enc.encode("aad1"))), "a@b.com");
  await assertRejects(() => openAtRest(key, blob, enc.encode("aad2")));
});

Deno.test("hmac differs by secret", async () => {
  const a = await hmac(new Uint8Array(32).fill(1), "x");
  const b = await hmac(new Uint8Array(32).fill(2), "x");
  assert(a.some((v, i) => v !== b[i]));
});

Deno.test("base64url round trip", () => {
  const bytes = new Uint8Array([251, 255, 0, 1, 62, 63]);
  assertEquals(unb64(b64url(bytes)), bytes);
});

Deno.test("HIBP description is plain text and capped", () => {
  assertEquals(plainText('<a href="x">Adobe</a> &amp; co'), "Adobe & co");
  assertEquals(plainText("x".repeat(2000)).length, 1000);
});

Deno.test("HIBP breach mapping keeps the documented fields", () => {
  const b = mapBreach({
    Name: "Adobe",
    Title: "Adobe",
    Domain: "Adobe.com",
    BreachDate: "2013-10-04",
    AddedDate: "2013-12-04T00:00:00Z",
    PwnCount: 152445165,
    DataClasses: ["Email addresses", 3],
    IsVerified: true,
    Description: "<p>In October 2013</p>",
  })!;
  assertEquals(b.domain, "adobe.com");
  assertEquals(b.data_classes, ["Email addresses"]);
  assertEquals(b.description, "In October 2013");
  assertEquals(mapBreach({}), null);
});
