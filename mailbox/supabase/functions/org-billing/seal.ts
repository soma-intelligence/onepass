// AES-256-GCM sealing for the org invite code kept between checkout and the post-payment page.
// Layout: 12-byte random nonce, then ciphertext with the GCM tag.

const NONCE = 12;

/** Import a base64 key. Needs at least 32 bytes; only the first 32 are used. */
export async function sealKey(b64: string): Promise<CryptoKey> {
  let raw: Uint8Array;
  try {
    raw = Uint8Array.from(atob(b64.trim()), (c) => c.charCodeAt(0));
  } catch {
    throw new Error("seal key is not base64");
  }
  if (raw.length < 32) throw new Error("seal key must be at least 32 bytes");
  return await crypto.subtle.importKey("raw", raw.slice(0, 32), "AES-GCM", false, ["encrypt", "decrypt"]);
}

export async function seal(key: CryptoKey, text: string): Promise<Uint8Array> {
  const nonce = crypto.getRandomValues(new Uint8Array(NONCE));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, new TextEncoder().encode(text)),
  );
  const out = new Uint8Array(NONCE + ct.length);
  out.set(nonce, 0);
  out.set(ct, NONCE);
  return out;
}

/** Throws when the data was altered, truncated, or sealed with another key. */
export async function open(key: CryptoKey, sealed: Uint8Array): Promise<string> {
  if (sealed.length < NONCE + 16) throw new Error("sealed data too short");
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: sealed.slice(0, NONCE) },
    key,
    sealed.slice(NONCE),
  );
  return new TextDecoder().decode(pt);
}
