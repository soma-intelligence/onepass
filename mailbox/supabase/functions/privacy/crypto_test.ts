import { assert, assertEquals, assertRejects } from "@std/assert";
import { agentKey, b64url, hmac, openAtRest, openSealed, sealAtRest, sealTo, unb64 } from "./crypto.ts";
import { mapBreach, plainText } from "./hibp.ts";

const enc = new TextEncoder();

Deno.test("seal to the agent key opens with the agent key", async () => {
  const agent = await agentKey(new Uint8Array(32).fill(5));
  const blob = await sealTo(agent.publicKey, enc.encode("profile"));
  assertEquals(blob[0], 1);
  assertEquals(new TextDecoder().decode(await openSealed(agent, blob)), "profile");
});

Deno.test("sealed blob does not open with another key or when altered", async () => {
  const agent = await agentKey(new Uint8Array(32).fill(5));
  const other = await agentKey(new Uint8Array(32).fill(6));
  const blob = await sealTo(agent.publicKey, enc.encode("profile"));
  await assertRejects(() => openSealed(other, blob));
  const bad = blob.slice();
  bad[bad.length - 1] ^= 1;
  await assertRejects(() => openSealed(agent, bad));
  const head = blob.slice();
  head[0] = 2;
  await assertRejects(() => openSealed(agent, head));
});

Deno.test("agent public key follows RFC 7748 (scalar 1..32 vector)", async () => {
  // RFC 7748 section 6.1, Alice's private key and public key.
  const priv = new Uint8Array(
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a".match(/../g)!.map((h) => parseInt(h, 16)),
  );
  const { publicKey } = await agentKey(priv);
  const hex = Array.from(publicKey, (b) => b.toString(16).padStart(2, "0")).join("");
  assertEquals(hex, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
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
