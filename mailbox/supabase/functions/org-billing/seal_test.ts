import { assertEquals, assertRejects } from "@std/assert";
import { open, seal, sealKey } from "./seal.ts";

function b64(n: number): string {
  return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(n))));
}

Deno.test("seal_roundtrip", async () => {
  const key = await sealKey(b64(32));
  const text = "inv-" + "ab".repeat(32);
  const sealed = await seal(key, text);
  assertEquals(sealed.length, 12 + text.length + 16);
  assertEquals(await open(key, sealed), text);
  const again = await seal(key, text);
  assertEquals(sealed.slice(0, 12).join() === again.slice(0, 12).join(), false);
});

Deno.test("open_rejects_tampered", async () => {
  const key = await sealKey(b64(32));
  const sealed = await seal(key, "secret");
  sealed[sealed.length - 1] ^= 1;
  await assertRejects(() => open(key, sealed));
  const other = await sealKey(b64(32));
  const sealedByKey = await seal(key, "secret");
  await assertRejects(() => open(other, sealedByKey));
  await assertRejects(() => open(key, new Uint8Array(5)));
});

Deno.test("short_key_refused", async () => {
  await assertRejects(() => sealKey(b64(31)));
  await assertRejects(() => sealKey(""));
});
